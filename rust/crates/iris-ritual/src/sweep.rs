//! `iris sweep` (P8-42), a port of `iris/sweep.py` and of `cli.cmd_sweep`'s loop: every route of a profile, in ONE browser, plus the one arm no single route can reach.
//!
//! `ritual.verify` takes one url and returns one verdict; the question here needs two. Two different routes cannot honestly produce the same picture, and nothing in iris could
//! say so until one browser held two routes at once (C-11): on a live remote app `iris verify NAME` returned two near-identical PNGs of the same loading spinner for two routes, each a
//! `pass` on evidence that was individually correct. Only the pair is evidence.
//!
//! **Which half is load-bearing.** `content_digest` ignores chrome landmarks, so a shell with no text of its own is already `fail:blank` per route and the `no-content` pair
//! only CORROBORATES (it names the routes that share the emptiness). The half that changes an outcome is `same-page`: a shell carrying any text at all passes per route and is
//! caught only by the pair.
//!
//! **The signal, measured and not assumed.** A spinner ANIMATES, so two captures of the same spinner differ by hundreds of thousands of pixels while the digests agree exactly:
//! the digest is the strong signal and the pixels the weak one. `no-content` needs no pixels; `same-page` needs the digest equal AND NON-empty AND the pictures within
//! [`SAME_PICTURE_FRACTION`] of each other (a digest is a length and three counts, and a collision between two genuinely different pages is possible).
//!
//! **Neither is a `fail:`.** iris cannot tell "this app is broken" from "these two routes are supposed to look the same" (the profile's `aliases` is where that is declared),
//! so a route in an offending pair is `unverified:indistinct`, and a state that renders exactly what its own route renders is `unverified:unchanged-state`.
//!
//! The pure half (the pair rule, the downgrade, the ranking, the row shape) needs no browser and is tested alone; [`run`] drives one [`Proving`] over the routes and then the
//! states, and [`finish`] turns what it collected into the result `cmd_sweep` prints.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::time::Instant;

use iris_cdp::Browser;
use iris_state::outpath::Door;
use iris_verdict::{arms, pystr};
use iris_verdict::states::State;
use iris_verdict::Value;

use crate::oneshot::{Look, Proving, Stop, World};
use crate::reads::PageReads;
use crate::result;
use crate::settle::{has_content, Reads};
use crate::{prove, stability};

/// How different two captures must be, per channel, to count as different pictures: the slack `visual.compare` uses for a baseline, since this is a comparison between two
/// screenshots from the same browser at the same size.
pub const PIXEL_TOLERANCE: i64 = 8;

/// The fraction of differing pixels below which two captures are "the same picture". Deliberately tiny rather than zero: a clock, a cursor or a single animated frame should
/// not rescue two routes that are otherwise identical, and exact equality would make the arm trivially escapable by any page with a moving pixel on it.
pub const SAME_PICTURE_FRACTION: f64 = 0.001;

/// `sweep.RESULT_KEYS`, in the order a result carries them.
pub const RESULT_KEYS: [&str; 12] =
    ["state", "arm", "repo", "reason", "routes", "indistinct", "declared_aliases", "out_error", "states", "unchanged_states", "profile_source", "unfinished"];

/// The arm of a row the sweep itself downgraded from `pass`: a route that could not be told apart from another.
pub const INDISTINCT_ARM: &str = "unverified:indistinct";
/// The arm of a state row whose flow changed nothing iris can see.
pub const UNCHANGED_ARM: &str = "unverified:unchanged-state";

/// How a state's reading is keyed in the readings (`profiles.State.label`).
pub const STATE_MARK: &str = " [state:";

/// `sweep.is_state_key`: is this reading a STATE rather than a plain route.
#[must_use]
pub fn is_state_key(key: &str) -> bool {
    key.contains(STATE_MARK)
}

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

/// `profiles.State.label`.
#[must_use]
pub fn state_label(route: &str, name: &str) -> String {
    format!("{route}{STATE_MARK}{name}]")
}

/// `sweep.result(state, repo, reason, **extra)`: the full-shaped answer, every key of [`RESULT_KEYS`] present, stamped with its arms. `extra` replaces a key in place or is
/// appended after `profile_source` and `unfinished` (`device`, `outside_root`), in the order given. The print boundary stamps `profile_source` (`profiles.stamp`).
#[must_use]
pub fn result(state: &str, repo: &str, reason: &str, extra: Vec<(&str, Value)>) -> Value {
    let mut out: Vec<(String, Value)> = RESULT_KEYS.iter().map(|k| ((*k).to_string(), Value::Null)).collect();
    let put = |out: &mut Vec<(String, Value)>, key: &str, value: Value| match out.iter_mut().find(|(k, _)| k == key) {
        Some(slot) => slot.1 = value,
        None => out.push((key.to_string(), value)),
    };
    put(&mut out, "state", s(state));
    put(&mut out, "repo", s(repo));
    put(&mut out, "reason", s(reason));
    for key in ["routes", "indistinct", "declared_aliases", "states", "unchanged_states", "unfinished"] {
        put(&mut out, key, Value::List(Vec::new()));
    }
    for (key, value) in extra {
        put(&mut out, key, value);
    }
    let mut value = Value::Dict(out);
    arms::stamp(&mut value);
    value
}

/// `sweep._alias_pairs(prof)`: every unordered pair of routes the profile declares as the same page, each as `(a, b)` with `a < b`.
#[must_use]
pub fn alias_pairs(aliases: &[Vec<String>]) -> BTreeSet<(String, String)> {
    let mut pairs = BTreeSet::new();
    for group in aliases {
        let mut sorted = group.clone();
        sorted.sort();
        for (i, a) in sorted.iter().enumerate() {
            for b in &sorted[i + 1..] {
                pairs.insert((a.clone(), b.clone()));
            }
        }
    }
    pairs
}

/// What one route (or state) read: the content digest (`None` is NOT MEASURED and can never make a pair), the judged PNG, where the document ended, and whether iris loaded it.
#[derive(Clone, Debug, Default)]
pub struct Reading {
    pub digest: Option<String>,
    pub png: Option<Vec<u8>>,
    pub final_url: Option<String>,
    pub loaded: bool,
}

/// The readings of a sweep, keyed by route or state label: ONE namespace, a later reading of a key replacing the earlier (a Python dict).
#[derive(Clone, Debug, Default)]
pub struct Readings(Vec<(String, Reading)>);

impl Readings {
    pub fn put(&mut self, key: &str, reading: Reading) {
        match self.0.iter_mut().find(|(k, _)| k == key) {
            Some(slot) => slot.1 = reading,
            None => self.0.push((key.to_string(), reading)),
        }
    }

    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Reading> {
        self.0.iter().find(|(k, _)| k == key).map(|(_, r)| r)
    }

    fn sorted_keys(&self) -> Vec<&str> {
        let mut keys: Vec<&str> = self.0.iter().map(|(k, _)| k.as_str()).collect();
        keys.sort_unstable();
        keys
    }
}

/// `sweep.compare(readings, aliases)`: which route pairs iris cannot tell apart. Pure, so it is testable alone: one dict per offending pair, `{routes, digest, kind,
/// pixel_fraction, reason}`.
///
/// A digest of `None` is NOT MEASURED and can never make a pair. A STATE IS NEVER PAIRED WITH A ROUTE: a state whose flow types one character into a form read
/// digest-identical to its own route, the pair fired, and `indistinct` downgraded the ROUTE on evidence that came from a state. "This state is indistinguishable from its own
/// route" is a fact about the STATE, reported by [`unchanged_states`] and downgrading the state row alone.
#[must_use]
pub fn compare(readings: &Readings, aliases: &BTreeSet<(String, String)>) -> Vec<Value> {
    let keys = readings.sorted_keys();
    let mut found = Vec::new();
    for (i, a) in keys.iter().enumerate() {
        for b in &keys[i + 1..] {
            if aliases.contains(&((*a).to_string(), (*b).to_string())) {
                continue;
            }
            if is_state_key(a) != is_state_key(b) {
                continue;
            }
            let (da, db) = (readings.get(a).and_then(|r| r.digest.as_deref()), readings.get(b).and_then(|r| r.digest.as_deref()));
            let (Some(da), Some(db)) = (da, db) else { continue };
            if da != db {
                continue;
            }
            let routes = Value::List(vec![s(a), s(b)]);
            if has_content(Some(da)) {
                found.push(Value::Dict(vec![
                    ("routes".into(), routes),
                    ("digest".into(), s(da)),
                    ("kind".into(), s("same-page")),
                    ("pixel_fraction".into(), Value::Null),
                    ("reason".into(), Value::Str(format!("both routes rendered the same content (digest {da})"))),
                ]));
            } else {
                found.push(Value::Dict(vec![
                    ("routes".into(), routes),
                    ("digest".into(), s(da)),
                    ("kind".into(), s("no-content")),
                    ("pixel_fraction".into(), Value::Null),
                    (
                        "reason".into(),
                        Value::Str(format!("neither route rendered any content of its own (digest {da}), so neither capture is evidence about the route it was asked about")),
                    ),
                ]));
            }
        }
    }
    found
}

/// `sweep.unchanged_states(readings, states)`: states whose page is indistinguishable from their OWN route, `states` being `(label, route)` pairs. The half of the
/// route/state comparison that IS worth reporting, kept apart from [`compare`] because it is a fact about the STATE and must downgrade the state row alone: the recording may
/// have gone stale, or the state may never have been visible. A digest of `None` on either side is NOT MEASURED and never a finding.
#[must_use]
pub fn unchanged_states(readings: &Readings, states: &[(String, String)]) -> Vec<Value> {
    let mut sorted: Vec<&(String, String)> = states.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    // a dict keyed by label: the later of two equal labels wins, and each label is reported once
    sorted.dedup_by(|b, a| a.0 == b.0);
    let mut out = Vec::new();
    for (label, route) in sorted {
        let (Some(da), Some(db)) = (readings.get(label).and_then(|r| r.digest.as_deref()), readings.get(route).and_then(|r| r.digest.as_deref())) else { continue };
        if da != db {
            continue;
        }
        out.push(Value::Dict(vec![
            ("state".into(), s(label)),
            ("route".into(), s(route)),
            ("digest".into(), s(da)),
            (
                "reason".into(),
                Value::Str(format!(
                    "this state renders exactly what {route} already renders (digest {da}), so the flow did not change anything iris can see: either the recording has gone stale or the state was never visible"
                )),
            ),
        ]));
    }
    out
}

fn number(v: Option<&Value>) -> Option<f64> {
    match v? {
        Value::Int(n) => Some(*n as f64),
        Value::Float(f) => Some(*f),
        Value::Bool(b) => Some(f64::from(u8::from(*b))),
        _ => None,
    }
}

fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Int(n)) => *n != 0,
        Some(Value::Float(f)) => *f != 0.0,
        Some(Value::Str(s)) => !s.is_empty(),
        Some(Value::List(l)) => !l.is_empty(),
        Some(Value::Dict(d)) => !d.is_empty(),
        Some(Value::BigInt(_)) => true,
    }
}

/// The fraction of pixels two captures differ by, from the in-Chrome diff's counts, or `None` where the comparison could not be made (`confirm_pixels`' reading of `_diff`).
fn fraction_of(diff: &Value) -> Option<Value> {
    if truthy(diff.get("size_mismatch")) {
        return None;
    }
    // `float(diff.get("total") or 0) or None`
    let total = if truthy(diff.get("total")) { number(diff.get("total")) } else { Some(0.0) }.filter(|t| *t != 0.0);
    let changed = diff.get("changed").filter(|c| !matches!(c, Value::Null));
    if let (Some(total), Some(changed)) = (total, changed) {
        // `changed / total`: a non-number is a TypeError the Python's `except Exception` turns into "could not compare"
        return number(Some(changed)).map(|c| Value::Float(c / total));
    }
    diff.get("fraction").filter(|f| !matches!(f, Value::Null)).cloned()
}

/// `sweep.confirm_pixels(b, readings, candidates)`: second-source the `same-page` candidates against the actual pictures. The `no-content` ones need no confirmation and get
/// none. A comparison iris could not make leaves the candidate STANDING with `pixel_fraction` null: a confirmation that did not happen is not a refutation. A candidate whose
/// pictures differ by more than [`SAME_PICTURE_FRACTION`] is two different pages that share a digest, and is dropped.
#[must_use]
pub fn confirm_pixels(b: &Browser, readings: &Readings, candidates: Vec<Value>) -> Vec<Value> {
    confirm_with(candidates, readings, |pa, pb| {
        crate::baseline::diff_with(b, pa, pb, PIXEL_TOLERANCE, false, 20.0).ok().as_ref().and_then(fraction_of)
    })
}

/// [`confirm_pixels`] over any comparison of two pictures (`None` when it could not be made), so the rule is testable without a browser.
pub fn confirm_with(candidates: Vec<Value>, readings: &Readings, compare: impl Fn(&[u8], &[u8]) -> Option<Value>) -> Vec<Value> {
    let mut out = Vec::new();
    for cand in candidates {
        if cand.get("kind").and_then(Value::as_str) != Some("same-page") {
            out.push(cand);
            continue;
        }
        let names: Vec<String> = match cand.get("routes") {
            Some(Value::List(l)) => l.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
            _ => Vec::new(),
        };
        let png_of = |i: usize| names.get(i).and_then(|n| readings.get(n)).and_then(|r| r.png.as_deref()).filter(|p| !p.is_empty());
        let fraction = match (png_of(0), png_of(1)) {
            (Some(pa), Some(pb)) => compare(pa, pb),
            _ => None,
        };
        let mut cand = cand;
        result::set(&mut cand, "pixel_fraction", fraction.clone().unwrap_or(Value::Null));
        if fraction.as_ref().and_then(|f| number(Some(f))).is_some_and(|f| f > SAME_PICTURE_FRACTION) {
            // the digests collided and the pictures do not agree
            continue;
        }
        let said = cand.get("reason").and_then(Value::as_str).unwrap_or("").to_string();
        let tail = if fraction.is_some() {
            " and the captures are the same picture"
        } else {
            " (iris could not compare the captures, so this stands unconfirmed rather than dismissed)"
        };
        result::set(&mut cand, "reason", Value::Str(format!("{said}{tail}")));
        out.push(cand);
    }
    out
}

/// `sweep.tally(verdicts)`: `{verdict: count}` for the non-pass verdicts, in first-seen order.
#[must_use]
pub fn tally(verdicts: &[String]) -> Vec<(String, i64)> {
    let mut out: Vec<(String, i64)> = Vec::new();
    for v in verdicts.iter().filter(|v| v.as_str() != "pass") {
        match out.iter_mut().find(|(k, _)| k == v) {
            Some(slot) => slot.1 += 1,
            None => out.push((v.clone(), 1)),
        }
    }
    out
}

fn text_of(v: &Value, key: &str) -> String {
    v.get(key).and_then(Value::as_str).unwrap_or("").to_string()
}

/// `sweep.downgrade_rows(rows, indistinct, echoed)`: downgrade, in place, every passing row the cross-route findings cannot vouch for. A route in an `indistinct` pair, or a
/// state that `echoed` its own route, is no longer a `pass`: the per-route verdicts are exactly what could not see it. The row's `arm` is set WITH the verdict.
pub fn downgrade_rows(rows: &mut [Value], indistinct: &BTreeSet<String>, echoed: &BTreeSet<String>) {
    for row in rows.iter_mut() {
        let route = text_of(row, "route");
        if echoed.contains(&route) && text_of(row, "verdict") == "pass" {
            result::set(row, "verdict", s("unverified"));
            result::set(row, "arm", s(UNCHANGED_ARM));
            result::set(row, "reason", s("this state renders exactly what its own route renders, so the flow changed nothing iris can see; see `unchanged_states`"));
        }
        if indistinct.contains(&route) && text_of(row, "verdict") == "pass" {
            result::set(row, "verdict", s("unverified"));
            result::set(row, "arm", s(INDISTINCT_ARM));
            result::set(row, "reason", s("this route could not be told apart from another route of the same app; see `indistinct`"));
        }
    }
}

/// `sweep.worst_arm(state, rows)`: the arm a sweep's own top-level `unverified` carries: its first `unverified` row's, if that row names one a table knows.
#[must_use]
pub fn worst_arm(state: &str, rows: &[Value]) -> Option<String> {
    if state != "unverified" {
        return None;
    }
    rows.iter().find_map(|row| {
        let arm = row.get("arm").and_then(Value::as_str)?;
        (text_of(row, "verdict") == "unverified" && arm.starts_with("unverified:") && State::parse(arm).is_some()).then(|| arm.to_string())
    })
}

/// `sweep.worst_state(verdicts)`: the state a whole sweep reports. `swept` only when every route passed, else the RANKED worst (never the first non-pass).
#[must_use]
pub fn worst_state(verdicts: &[String]) -> String {
    let bad: Vec<String> = verdicts.iter().filter(|v| v.as_str() != "pass").cloned().collect();
    if bad.is_empty() {
        "swept".to_string()
    } else {
        stability::worst_verdict(&bad)
    }
}

/// `cli._clipped_at_width(reading)` for a sweep row: `{"clipped": n}`, or null where the count is not the whole story (a capped scan never reads as a clean 0).
fn clipped_of(reading: Option<&Value>) -> Vec<(String, Value)> {
    let Some(r) = reading.filter(|r| r.get("measured") == Some(&Value::Bool(true))) else { return vec![("clipped".to_string(), Value::Null)] };
    let n = r.get("fully_clipped").cloned().unwrap_or(Value::Null);
    if r.get("truncated") != Some(&Value::Bool(false)) || r.get("unread_frames") != Some(&Value::Int(0)) {
        return vec![("clipped".to_string(), Value::Null), ("clipped_at_least".to_string(), n)];
    }
    vec![("clipped".to_string(), n)]
}

/// `cli._frames_in_row(reading)`: a `frames` reading reduced to what a sweep row can afford. A survey that found no frame is `{measured: true, count: 0}` and the zeros beside it
/// are not repeated; anything else keeps the counts and the verdict-bearing share without the named list. `None` stays `None`, and a survey that was not taken stays
/// `measured: false`, never a zero.
#[must_use]
pub fn frames_in_row(reading: Option<&Value>) -> Value {
    let Some(r @ Value::Dict(_)) = reading else { return reading.cloned().unwrap_or(Value::Null) };
    let measured = r.get("measured") == Some(&Value::Bool(true));
    let count_is_zero = matches!(r.get("count"), Some(Value::Int(0) | Value::Bool(false))) || matches!(r.get("count"), Some(Value::Float(f)) if *f == 0.0);
    let none_found = measured && count_is_zero;
    if none_found {
        return Value::Dict(vec![("measured".into(), Value::Bool(true)), ("count".into(), Value::Int(0))]);
    }
    let keep = ["measured", "count", "read", "unread", "union", "dominates", "unexamined"];
    Value::Dict(keep.iter().map(|k| ((*k).to_string(), r.get(k).cloned().unwrap_or(Value::Null))).collect())
}

/// `cli._sweep_row(res, route=, state_name=, state_navigated=)`: one row, the verify result with its clipping reading reduced to `clipped` and its frames to the compact form.
/// A sweep embeds every route's whole result, and the MCP door replaces any answer over 40,000 characters with a preview, so a row carries what `--widths` carries.
#[must_use]
pub fn sweep_row(res: &Value, route: &str, state_name: Option<&str>, state_navigated: Option<bool>) -> Value {
    let Value::Dict(items) = res else { return res.clone() };
    let mut row: Vec<(String, Value)> = items.clone();
    let put = |row: &mut Vec<(String, Value)>, key: &str, value: Value| match row.iter_mut().find(|(k, _)| k == key) {
        Some(slot) => slot.1 = value,
        None => row.push((key.to_string(), value)),
    };
    put(&mut row, "route", s(route));
    put(&mut row, "state_name", state_name.map_or(Value::Null, s));
    put(&mut row, "state_navigated", state_navigated.map_or(Value::Null, Value::Bool));
    let clipping = row.iter().position(|(k, _)| k == "clipping").map(|i| row.remove(i).1);
    for (k, v) in clipped_of(clipping.as_ref()) {
        put(&mut row, &k, v);
    }
    let frames = frames_in_row(row.iter().find(|(k, _)| k == "frames").map(|(_, v)| v));
    put(&mut row, "frames", frames);
    Value::Dict(row)
}

/// One thing a sweep looks at: a plain route, or a state (a route plus a recorded flow that opens it).
#[derive(Clone)]
pub struct Item {
    /// The row's `route`: the route, or the state's label (`route [state:name]`).
    pub label: String,
    /// The route the url is built from (a state's own route).
    pub route: String,
    pub url: String,
    pub bounce: bool,
    pub ready: Option<(crate::ready::Spec, Option<f64>)>,
    /// `(name, flow)` of a state.
    pub state: Option<(String, String)>,
}

/// What a sweep is asked to do: the routes, then the states (a state's flow can leave residue a navigation does not clear, so states run LAST and can never contaminate a
/// route's verdict), the settle budget every look is given, the aliases the profile declares and the call's wall-clock budget.
pub struct Plan {
    pub items: Vec<Item>,
    pub settle: f64,
    pub aliases: Vec<Vec<String>>,
    /// The call's budget in seconds ([`prove::call_budget`]) and when the call began (before the browser starts: the launch is inside the budget).
    pub budget: f64,
    pub began: Instant,
}

/// What a sweep collected before its result is assembled.
pub struct Ran {
    pub rows: Vec<Value>,
    pub readings: Readings,
    pub pairs: Vec<Value>,
    pub unchanged: Vec<Value>,
    pub unfinished: Vec<String>,
    /// `Some(text)`: the browser failed (`BrowserError`), and `rows` are the verdicts already collected (they survive the failure that ended the run).
    pub failed: Option<String>,
    /// `Some(sentence)`: D-14, a document of a pinned run came under a certificate the pin did not sign (or the leaf check could not read it). The whole sweep ends there as `refused:sandbox`: the
    /// rows already taken are kept and named, the routes after it are not looked at, and no pair is compared.
    pub refused: Option<String>,
}

fn final_url_of(res: &Value) -> Option<String> {
    res.get("final_url").and_then(Value::as_str).filter(|u| !u.is_empty()).map(str::to_string)
}

/// `cmd_sweep`'s loop over an open [`Proving`]: every route then every state on the ONE browser, a reading of each, and the cross-route comparison. A look that raises ends
/// the run with the rows already taken kept. The tab is not sent away between looks, and a sign-in is established once ([`Proving`] remembers it).
#[must_use]
pub fn run(p: &mut Proving, world: &World<'_>, plan: &Plan) -> Ran {
    let mut rows: Vec<Value> = Vec::new();
    let mut readings = Readings::default();
    let mut unfinished: Vec<String> = Vec::new();
    for item in &plan.items {
        // between rows, and never before the first: a call that was given no row to run answers nothing
        let spent = !rows.is_empty() && plan.began.elapsed().as_secs_f64() >= plan.budget;
        if !unfinished.is_empty() || spent {
            unfinished.push(item.label.clone());
            continue;
        }
        let shot: RefCell<Option<Vec<u8>>> = RefCell::new(None);
        let keep = |png: &[u8]| {
            let mut slot = shot.borrow_mut();
            if slot.is_none() {
                *slot = Some(png.to_vec());
            }
        };
        let look = Look {
            url: &item.url,
            bounce: item.bounce,
            settle: Some(plan.settle),
            after: item.state.as_ref().map(|(_, flow)| flow.as_str()).filter(|f| !f.is_empty()),
            ready: item.ready.clone(),
            capture: Some(&keep),
        };
        let res = match p.look(world, &look) {
            Ok(v) => v,
            Err(Stop::Browser(why)) => return Ran { rows, readings, pairs: Vec::new(), unchanged: Vec::new(), unfinished, failed: Some(why), refused: None },
            Err(Stop::Sandbox(why)) => return Ran { rows, readings, pairs: Vec::new(), unchanged: Vec::new(), unfinished, failed: None, refused: Some(why) },
        };
        let png = shot.borrow().clone();
        let preflight_ok = res.get("preflight").and_then(|pf| pf.get("ok")).is_some_and(|ok| truthy(Some(ok)));
        let navigated_nowhere = !truthy(res.get("navigation"));
        match &item.state {
            None => {
                // THE STATE ITSELF, never a proxy for it
                let login = res.get("login").and_then(|l| l.get("state")).and_then(Value::as_str);
                // AND ONLY WHEN IRIS ACTUALLY LOADED THIS ROUTE (a preflight that failed, a login that did not work, a navigation that produced no document leave the tab on the
                // PREVIOUS page, and banking that digest under this route's name announces a pair of one page with itself)
                let loaded = preflight_ok && matches!(login, None | Some("signed-in")) && navigated_nowhere;
                readings.put(&item.label, Reading { digest: loaded.then(|| content_digest(p)).flatten(), png, final_url: final_url_of(&res), loaded });
                rows.push(sweep_row(&res, &item.label, None, None));
            }
            Some((name, _)) => {
                // A STATE IRIS DID NOT REACH BANKS NO DIGEST: the `after` result is the authority here, not the verdict
                let opened = res.get("after").and_then(|a| a.get("state")).and_then(Value::as_str) == Some("opened");
                // A FLOW THAT NAVIGATED IS NOT THIS STATE, compared against the route's OWN observed url, never the one iris asked for
                let base = readings.get(&item.route).and_then(|r| r.final_url.clone());
                let went = final_url_of(&res);
                let navigated = opened && matches!((&went, &base), (Some(w), Some(b)) if w != b);
                let loaded = preflight_ok && opened && !navigated && navigated_nowhere;
                readings.put(&item.label, Reading { digest: loaded.then(|| content_digest(p)).flatten(), png, final_url: None, loaded });
                let mut row = sweep_row(&res, &item.label, Some(name), Some(navigated));
                if navigated {
                    let was = text_of(&row, "reason");
                    let landed = went.unwrap_or_default();
                    result::set(
                        &mut row,
                        "reason",
                        Value::Str(format!(
                            "{was} (the flow left this state's own route and ended on {landed}, so iris did not compare it against anything: a state whose page is another route is not a distinct thing to compare)"
                        )),
                    );
                }
                rows.push(row);
            }
        }
    }
    let pairs = confirm_pixels(p.browser(), &readings, compare(&readings, &alias_pairs(&plan.aliases)));
    let states: Vec<(String, String)> = plan.items.iter().filter(|i| i.state.is_some()).map(|i| (i.label.clone(), i.route.clone())).collect();
    let unchanged = unchanged_states(&readings, &states);
    Ran { rows, readings, pairs, unchanged, unfinished, failed: None, refused: None }
}

/// `ritual.content_digest(b)`: how much visible, non-chrome content the page is showing, as an opaque token; `None` for any reading iris could not take.
fn content_digest(p: &Proving) -> Option<String> {
    let mut reads = PageReads::new(p.browser(), p.page());
    let digest = reads.digest();
    reads.release();
    digest
}

/// What `--out DIR` asked of a sweep.
pub struct Out<'a> {
    pub dir: &'a str,
    pub outside_root: bool,
    pub door: &'a Door<'a>,
}

/// The picture's file name for a route: `"".join(c if c.isalnum() or c in "-_" else "_" ...) or "root"`. `str.isalnum` is `pystr::is_alnum`, NOT `char::is_alphanumeric`: Rust's
/// Alphabetic includes Other_Alphabetic (a combining vowel sign such as U+0947, U+0345), which Python's `isalpha` does not (review round 1 of P8-42, LOW-1).
fn file_base(label: &str) -> String {
    let base: String = label.chars().map(|c| if pystr::is_alnum(c) || c == '-' || c == '_' { c } else { '_' }).collect();
    if base.is_empty() {
        "root".to_string()
    } else {
        base
    }
}

/// `cmd_sweep`'s tail: the downgrades, the ranked state, the reason, the budget, `--out`, and the result. `server_leak` is `_server_leak(serve_res, stop_res)` (the server axis
/// LAST, so it outranks even the cross-route arm). `declared` is what the profile declared (`states`, `declared_aliases`), not what the run managed to cover.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn finish(ran: Ran, repo: &str, plan: &Plan, declared_states: &[(String, String, String)], out: Option<&Out<'_>>, server_leak: Option<(&str, String)>, device: Option<Value>) -> Value {
    let Ran { mut rows, readings, pairs, unchanged, unfinished, .. } = ran;
    let indistinct: BTreeSet<String> = pairs.iter().flat_map(|p| match p.get("routes") { Some(Value::List(l)) => l.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(), _ => Vec::new() }).collect();
    let echoed: BTreeSet<String> = unchanged.iter().filter_map(|u| u.get("state").and_then(Value::as_str).map(str::to_string)).collect();
    // WORST WINS, and an indistinct pair outranks a per-route pass, because the per-route verdicts are exactly what could not see it
    downgrade_rows(&mut rows, &indistinct, &echoed);
    let verdicts: Vec<String> = rows.iter().map(|r| text_of(r, "verdict")).collect();
    let mut state = worst_state(&verdicts);
    let n_states = rows.iter().filter(|r| r.get("state_name").and_then(Value::as_str).is_some_and(|n| !n.is_empty())).count();
    let mut reason = format!(
        "{} route(s){}, {} indistinguishable pair(s){}",
        rows.len() - n_states,
        if n_states > 0 { format!(" and {n_states} state(s)") } else { String::new() },
        pairs.len(),
        if state == "swept" {
            String::new()
        } else {
            let mut counts = tally(&verdicts);
            counts.sort();
            format!("; {}", counts.iter().map(|(v, n)| format!("{n} {v}")).collect::<Vec<_>>().join(", "))
        }
    );
    let mut top_arm: Option<String> = None;
    if !unfinished.is_empty() {
        // THE CALL'S BUDGET ENDED THE SWEEP: what was taken stands, what was not is named, and nothing here may read as `swept`
        let total = rows.len() + unfinished.len();
        reason = format!(
            "{}. {} of {total} row(s) were NOT run: {}. Rows taken: {reason}",
            prove::budget_sentence(plan.budget),
            unfinished.len(),
            unfinished.join(", ")
        );
        if state == "swept" {
            state = "unverified".to_string();
            top_arm = Some(prove::BUDGET_ARM.to_string());
        }
    }
    let mut out_error: Option<String> = None;
    let mut escaped = false;
    if let Some(out) = out {
        // THE ONE COMMAND THAT SAYS "THESE TWO LOOK THE SAME" MUST LET YOU LOOK, and nothing here may raise
        let (err, dir, was_escaped) = out.door.prepared_out(out.dir, true, out.outside_root, &[]);
        out_error = err;
        escaped = was_escaped;
        let dir = dir.unwrap_or_default();
        let mut used: Vec<(String, i64)> = Vec::new();
        for row in rows.iter_mut() {
            let label = text_of(row, "route");
            let Some(png) = readings.get(&label).and_then(|r| r.png.as_deref()).filter(|p| !p.is_empty()) else { continue };
            if out_error.is_some() {
                continue;
            }
            // UNIQUE, because two routes can sanitise to the same name
            let base = file_base(&label);
            let name = match used.iter_mut().find(|(b, _)| *b == base) {
                Some(slot) => {
                    slot.1 += 1;
                    format!("{base}-{}", slot.1)
                }
                None => {
                    used.push((base.clone(), 1));
                    base
                }
            };
            let path = if dir.ends_with('/') { format!("{dir}{name}.png") } else { format!("{dir}/{name}.png") };
            out_error = out.door.write_out(&path, png, out.outside_root, &[]);
            if out_error.is_some() {
                break;
            }
            result::set(row, "out", Value::Str(path));
        }
    }
    let mut reason = reason;
    if let Some((leak_state, why)) = server_leak {
        state = leak_state.to_string();
        reason = format!("{why}. The sweep itself was: {reason}");
    }
    let top_arm = top_arm.or_else(|| worst_arm(&state, &rows));
    let strs = |v: &[String]| Value::List(v.iter().map(|x| s(x)).collect());
    let mut extra: Vec<(&str, Value)> = vec![
        ("routes", Value::List(rows)),
        ("indistinct", Value::List(pairs)),
        ("out_error", out_error.map_or(Value::Null, |e| Value::Str(e))),
        ("unfinished", strs(&unfinished)),
    ];
    if let Some(arm) = top_arm {
        extra.push(("arm", Value::Str(arm)));
    }
    if escaped {
        extra.push(("outside_root", Value::Bool(true)));
    }
    extra.push(("declared_aliases", Value::List(plan.aliases.iter().map(|g| strs(g)).collect())));
    if let Some(device) = device {
        extra.push(("device", device));
    }
    extra.push(("unchanged_states", Value::List(unchanged)));
    extra.push(("states", declared(declared_states)));
    result(&state, repo, &reason, extra)
}

/// `[{"name", "route", "flow"} for st in prof.states]`: what the profile DECLARED, so a state that was skipped is visible as a row that is missing.
#[must_use]
pub fn declared(states: &[(String, String, String)]) -> Value {
    Value::List(states.iter().map(|(n, r, f)| Value::Dict(vec![("name".into(), s(n)), ("route".into(), s(r)), ("flow".into(), s(f))])).collect())
}

/// The answer of a run that could not begin or could not go on: `state` and `reason` with the rows already taken and the declared states (every other failure path of
/// `cmd_sweep` carries them, and `states` is the only way a skipped state is visible).
#[must_use]
pub fn failed(state: &str, repo: &str, reason: &str, rows: Vec<Value>, declared_states: Option<&[(String, String, String)]>) -> Value {
    let mut extra: Vec<(&str, Value)> = vec![("routes", Value::List(rows))];
    if let Some(d) = declared_states {
        extra.push(("states", declared(d)));
    }
    result(state, repo, reason, extra)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_name_is_cleaned_the_way_str_isalnum_does() {
        // each of these is `str.isalnum() == False` and `char::is_alphanumeric() == true` (measured)
        for mark in ['\u{0947}', '\u{093E}', '\u{0345}'] {
            assert!(!pystr::is_alnum(mark) && mark.is_alphanumeric(), "{mark:?} is the case that tells the two apart");
        }
        assert_eq!(file_base("/a.html?k=\u{0915}\u{093f}"), "_a_html_k_\u{0915}_");
        assert_eq!(file_base("/b?k=\u{03b9}\u{0345}"), "_b_k_\u{03b9}_");
        assert_eq!(file_base("/\u{0928}\u{092e}\u{0938}\u{094d}\u{0924}\u{0947}"), "_\u{0928}\u{092e}\u{0938}_\u{0924}_");
        assert_eq!(file_base("/a-b_c.d"), "_a-b_c_d");
        assert_eq!(file_base(""), "root");
    }

    fn reading(digest: Option<&str>) -> Reading {
        Reading { digest: digest.map(str::to_string), png: Some(vec![1, 2, 3]), final_url: None, loaded: digest.is_some() }
    }

    fn readings(rows: &[(&str, Option<&str>)]) -> Readings {
        let mut r = Readings::default();
        for (k, d) in rows {
            r.put(k, reading(*d));
        }
        r
    }

    fn kinds(found: &[Value]) -> Vec<(String, String, String)> {
        found
            .iter()
            .map(|f| {
                let Some(Value::List(r)) = f.get("routes") else { panic!() };
                (r[0].as_str().unwrap().to_string(), r[1].as_str().unwrap().to_string(), f.get("kind").and_then(Value::as_str).unwrap().to_string())
            })
            .collect()
    }

    #[test]
    fn two_routes_with_the_same_digest_are_a_pair_and_the_kind_says_what_it_rests_on() {
        let r = readings(&[("/a", Some("212|13|2|0")), ("/b", Some("212|13|2|0")), ("/c", Some("0|0|0|0")), ("/d", Some("0|0|0|0")), ("/e", Some("9|1|1|0"))]);
        let found = compare(&r, &BTreeSet::new());
        assert_eq!(kinds(&found), [("/a".into(), "/b".into(), "same-page".into()), ("/c".into(), "/d".into(), "no-content".into())]);
        assert_eq!(found[0].get("pixel_fraction"), Some(&Value::Null));
        assert_eq!(found[0].get("reason").and_then(Value::as_str), Some("both routes rendered the same content (digest 212|13|2|0)"));
    }

    #[test]
    fn a_digest_that_was_not_measured_can_never_make_a_pair() {
        let r = readings(&[("/a", None), ("/b", None), ("/c", Some("1|1|1|0"))]);
        assert!(compare(&r, &BTreeSet::new()).is_empty());
    }

    #[test]
    fn a_declared_alias_is_not_a_pair_and_the_pair_is_read_in_sorted_order() {
        let r = readings(&[("/b", Some("5|1|1|0")), ("/a", Some("5|1|1|0"))]);
        let aliases = alias_pairs(&[vec!["/b".to_string(), "/a".to_string()]]);
        assert_eq!(aliases.iter().collect::<Vec<_>>(), [&("/a".to_string(), "/b".to_string())]);
        assert!(compare(&r, &aliases).is_empty());
        assert_eq!(kinds(&compare(&r, &BTreeSet::new())), [("/a".into(), "/b".into(), "same-page".into())]);
    }

    #[test]
    fn a_state_is_never_paired_with_a_route_but_two_states_are() {
        let st = |n: &str| state_label("/a", n);
        let r = readings(&[("/a", Some("5|1|1|0")), (&st("one"), Some("5|1|1|0")), (&st("two"), Some("5|1|1|0"))]);
        let found = compare(&r, &BTreeSet::new());
        assert_eq!(found.len(), 1);
        assert_eq!(kinds(&found)[0].0, st("one"));
    }

    #[test]
    fn a_state_that_renders_its_own_route_is_unchanged_and_an_unmeasured_one_is_not() {
        let st = state_label("/a", "open");
        let r = readings(&[("/a", Some("5|1|1|0")), (&st, Some("5|1|1|0"))]);
        let out = unchanged_states(&r, &[(st.clone(), "/a".to_string())]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].get("state").and_then(Value::as_str), Some(st.as_str()));
        assert!(out[0].get("reason").and_then(Value::as_str).unwrap().starts_with("this state renders exactly what /a already renders (digest 5|1|1|0)"));
        let r = readings(&[("/a", Some("5|1|1|0")), (&st, None)]);
        assert!(unchanged_states(&r, &[(st, "/a".to_string())]).is_empty());
    }

    #[test]
    fn the_pixels_confirm_a_same_page_pair_and_dismiss_a_collision_and_a_failed_comparison_stands() {
        let r = readings(&[("/a", Some("5|1|1|0")), ("/b", Some("5|1|1|0")), ("/c", Some("0|0|0|0")), ("/d", Some("0|0|0|0"))]);
        let cands = compare(&r, &BTreeSet::new());
        // same picture
        let kept = confirm_with(cands.clone(), &r, |_, _| Some(Value::Float(0.0)));
        assert_eq!(kept.len(), 2);
        assert_eq!(kept[0].get("pixel_fraction"), Some(&Value::Float(0.0)));
        assert!(kept[0].get("reason").and_then(Value::as_str).unwrap().ends_with("(digest 5|1|1|0) and the captures are the same picture"));
        // the no-content pair needs no pixels and gets none
        assert_eq!(kept[1].get("pixel_fraction"), Some(&Value::Null));
        // a collision: the pictures differ
        let dismissed = confirm_with(cands.clone(), &r, |_, _| Some(Value::Float(0.5)));
        assert_eq!(kinds(&dismissed), [("/c".into(), "/d".into(), "no-content".into())]);
        // a comparison that could not be made leaves the candidate standing, said so
        let stands = confirm_with(cands, &r, |_, _| None);
        assert_eq!(stands.len(), 2);
        assert!(stands[0].get("reason").and_then(Value::as_str).unwrap().ends_with("(iris could not compare the captures, so this stands unconfirmed rather than dismissed)"));
        // a picture that was not kept is a comparison that could not be made
        let mut no_png = r.clone();
        no_png.put("/a", Reading { png: None, ..reading(Some("5|1|1|0")) });
        assert_eq!(confirm_with(compare(&no_png, &BTreeSet::new()), &no_png, |_, _| panic!("no picture, no comparison")).len(), 2);
    }

    #[test]
    fn the_fraction_is_the_counts_and_never_a_guess() {
        let d = |pairs: Vec<(&str, Value)>| Value::Dict(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect());
        assert_eq!(fraction_of(&d(vec![("total", Value::Int(1000)), ("changed", Value::Int(1))])), Some(Value::Float(0.001)));
        assert_eq!(fraction_of(&d(vec![("size_mismatch", Value::Bool(true)), ("total", Value::Int(1000)), ("changed", Value::Int(1))])), None);
        // no total: the diff's own fraction answers
        assert_eq!(fraction_of(&d(vec![("total", Value::Int(0)), ("changed", Value::Int(0)), ("fraction", Value::Float(0.25))])), Some(Value::Float(0.25)));
        assert_eq!(fraction_of(&d(vec![])), None);
    }

    #[test]
    fn a_passing_row_in_a_pair_or_a_stale_state_is_downgraded_with_its_arm_and_nothing_else_is() {
        let row = |route: &str, verdict: &str| Value::Dict(vec![("route".into(), s(route)), ("verdict".into(), s(verdict)), ("arm".into(), Value::Null), ("reason".into(), s("ok"))]);
        let mut rows = vec![row("/a", "pass"), row("/b", "fail:console"), row("/c", "pass"), row("/c [state:x]", "pass")];
        let ind: BTreeSet<String> = ["/a", "/b"].iter().map(|x| x.to_string()).collect();
        let echo: BTreeSet<String> = ["/c [state:x]"].iter().map(|x| x.to_string()).collect();
        downgrade_rows(&mut rows, &ind, &echo);
        let got: Vec<(&str, &str)> = rows.iter().map(|r| (r.get("verdict").and_then(Value::as_str).unwrap(), r.get("arm").and_then(Value::as_str).unwrap_or("-"))).collect();
        assert_eq!(got, [("unverified", INDISTINCT_ARM), ("fail:console", "-"), ("pass", "-"), ("unverified", UNCHANGED_ARM)]);
    }

    #[test]
    fn the_state_of_a_sweep_is_the_ranked_worst_and_swept_only_when_every_row_passed() {
        let v = |x: &[&str]| x.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(worst_state(&v(&["pass", "pass"])), "swept");
        assert_eq!(worst_state(&v(&[])), "swept");
        // a downgraded route 1 and a `fail:console` route 5: iris looked and found a broken route, which outranks "could not look"
        assert_eq!(worst_state(&v(&["unverified", "pass", "fail:console"])), "fail:console");
        assert_eq!(tally(&v(&["pass", "unverified", "fail:console", "unverified"])), [("unverified".to_string(), 2), ("fail:console".to_string(), 1)]);
    }

    #[test]
    fn the_arm_of_a_sweeps_own_unverified_is_its_first_unverified_rows() {
        let row = |verdict: &str, arm: &str| Value::Dict(vec![("verdict".into(), s(verdict)), ("arm".into(), s(arm))]);
        let rows = vec![row("fail:console", "fail:console"), row("unverified", "unknown"), row("unverified", INDISTINCT_ARM), row("unverified", UNCHANGED_ARM)];
        assert_eq!(worst_arm("unverified", &rows).as_deref(), Some(INDISTINCT_ARM));
        assert_eq!(worst_arm("fail:console", &rows), None);
        assert_eq!(worst_arm("unverified", &[row("unverified", "unverified:not-a-real-arm")]), None);
    }

    #[test]
    fn a_row_carries_clipped_and_the_compact_frames_and_not_the_whole_readings() {
        let res = Value::Dict(vec![
            ("verdict".into(), s("pass")),
            ("clipping".into(), Value::Dict(vec![("measured".into(), Value::Bool(true)), ("fully_clipped".into(), Value::Int(3)), ("truncated".into(), Value::Bool(false)), ("unread_frames".into(), Value::Int(0))])),
            ("frames".into(), Value::Dict(vec![("measured".into(), Value::Bool(true)), ("count".into(), Value::Int(0)), ("read".into(), Value::Int(0)), ("frames".into(), Value::List(vec![]))])),
            ("final_url".into(), s("http://x/")),
        ]);
        let row = sweep_row(&res, "/a", None, None);
        let Value::Dict(items) = &row else { panic!() };
        let keys: Vec<&str> = items.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, ["verdict", "frames", "final_url", "route", "state_name", "state_navigated", "clipped"]);
        assert_eq!(row.get("clipped"), Some(&Value::Int(3)));
        assert_eq!(row.get("frames"), Some(&Value::Dict(vec![("measured".into(), Value::Bool(true)), ("count".into(), Value::Int(0))])));
        // a capped scan is never a clean zero; a survey that found frames keeps the counts and drops the named list
        let capped = Value::Dict(vec![("measured".into(), Value::Bool(true)), ("fully_clipped".into(), Value::Int(0)), ("truncated".into(), Value::Bool(true)), ("unread_frames".into(), Value::Int(0))]);
        assert_eq!(clipped_of(Some(&capped)), [("clipped".to_string(), Value::Null), ("clipped_at_least".to_string(), Value::Int(0))]);
        let survey = Value::Dict(vec![("measured".into(), Value::Bool(true)), ("count".into(), Value::Int(2)), ("read".into(), Value::Int(1)), ("frames".into(), Value::List(vec![s("x")]))]);
        let Value::Dict(kept) = frames_in_row(Some(&survey)) else { panic!() };
        assert_eq!(kept.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(), ["measured", "count", "read", "unread", "union", "dominates", "unexamined"]);
        assert_eq!(frames_in_row(None), Value::Null);
        // a state row names its state and says whether the flow navigated
        let st = sweep_row(&res, "/a [state:x]", Some("x"), Some(false));
        assert_eq!((st.get("state_name"), st.get("state_navigated")), (Some(&s("x")), Some(&Value::Bool(false))));
    }

    #[test]
    fn a_result_has_every_key_in_the_pythons_order_and_the_extras_after_them() {
        let r = result("swept", "x", "why", vec![("device", s("d")), ("outside_root", Value::Bool(true)), ("unfinished", Value::List(vec![s("/z")]))]);
        let Value::Dict(items) = &r else { panic!() };
        let keys: Vec<&str> = items.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, ["state", "arm", "repo", "reason", "routes", "indistinct", "declared_aliases", "out_error", "states", "unchanged_states", "profile_source", "unfinished", "device", "outside_root"]);
        assert_eq!(r.get("arm"), Some(&Value::Null));
        assert_eq!(r.get("profile_source"), Some(&Value::Null));
        assert_eq!(result("refused:scheme", "x", "no", vec![]).get("arm").and_then(Value::as_str), Some("refused:scheme"));
    }
}
