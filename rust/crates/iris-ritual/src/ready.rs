//! `--ready-*`: the readiness spec, its sentence and its wait (`iris/presence.py` `parse`, `describe`, `sane_timeout`, `poll_timeout`, `wait`;
//! `iris/cli.py` `_ready_from_args`), P8-28.
//!
//! A readiness condition is CLOSED and page-free, so a spec iris cannot read is refused BEFORE a browser exists (`invalid --ready-*`) and never
//! run as "no condition". The wait is bounded twice: the deadline is clamped to `MAX_TIMEOUT` (a non-finite value is "do not wait", never an
//! endless poll), and the sleep backs off from `FIRST_POLL` to `MAX_POLL`, so a never-ready page costs a handful of reads and not a busy loop; it
//! always reads once, even at 0 seconds. AN ERROR IS NEVER MET: the last reading decides, and a reading that could not look is `met: false`.
//!
//! NOT NATIVE YET: the page READS (a role and name resolved through the observe listing and asked `check visible`; a text asked of the painted
//! text, shadow roots included) need `locators.resolve`, the ref table and `assertions._evaluate`, which are P8-35 to P8-37's. The loop takes a
//! reader, so it is exercised here against a scripted one; the one-shot driver (`oneshot.rs`) STOPS LOUDLY, never answers, when a run declares a
//! condition it cannot read.

use iris_verdict::pystr;
use iris_verdict::{text, Value};

use crate::consts;
use crate::settle::{sane_settle, Clock};

/// A canonical readiness spec (`presence.parse`): a role and name (and the position among several), or a text.
#[derive(Clone, Debug, PartialEq)]
pub enum Spec {
    Role { role: String, name: String, nth: Option<i64> },
    Text(String),
}

/// What `--ready-*` said, as `cli._ready_from_args` reads it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Flags {
    pub role: Option<String>,
    pub name: Option<String>,
    /// `--ready-nth` as the canonical decimal text of the `int` argparse read (a value past `i64` is still said exactly in the refusal).
    pub nth: Option<String>,
    pub text: Option<String>,
    pub timeout: Option<f64>,
}

/// `observe.ACTIONABLE_ROLES | observe.LANDMARK_ROLES`, sorted (the sentence names the first six).
fn readable_roles() -> Vec<&'static str> {
    let mut v: Vec<&'static str> = crate::ax::actionable_roles().iter().chain(crate::ax::landmark_roles()).copied().collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// `presence._printable`: a non-empty, bounded, `isprintable` string; the sentence says what to write instead.
fn printable_ok(value: &str, what: &str, limit: i64) -> Result<(), String> {
    if value.trim_matches(pystr::is_space).is_empty() {
        return Err(format!("{what} is empty. An empty {what} matches everything, which is no condition at all."));
    }
    let n = pystr::len(value) as i64;
    if n > limit {
        return Err(format!("{what} is {n} characters; the limit is {limit}"));
    }
    if text::printable(value, None).as_str() != value {
        return Err(format!("{what} carries a control, line-break or bidi character; write the plain visible text"));
    }
    Ok(())
}

/// A condition a PROFILE declared, as the canonical spec `presence.parse` made of it (`{text}` or `{role, name[, nth]}`, what `Profile.ready_for` hands a
/// verify), as a [`Spec`]. A profile's condition was validated when its file was read, so a value that is none of those shapes is `None`: no condition,
/// never a guess.
#[must_use]
pub fn spec_of_declared(declared: &Value) -> Option<Spec> {
    if let Some(Value::Str(t)) = declared.get("text") {
        return Some(Spec::Text(t.clone()));
    }
    let (Some(Value::Str(role)), Some(Value::Str(name))) = (declared.get("role"), declared.get("name")) else { return None };
    let nth = match declared.get("nth") {
        Some(Value::Int(n)) => Some(*n),
        _ => None,
    };
    Some(Spec::Role { role: role.clone(), name: name.clone(), nth })
}

/// `presence.parse(raw, "--ready")` for the keys a shoot can carry. `Ok(None)` is "nothing declared"; a refusal is the sentence it carries.
///
/// # Errors
/// The sentence `cli._ready_from_args` puts after `invalid --ready-*: `.
pub fn parse(f: &Flags) -> Result<Option<(Spec, Option<f64>)>, String> {
    let label = "--ready";
    if f.role.is_none() && f.name.is_none() && f.nth.is_none() && f.text.is_none() {
        if f.timeout.is_some() {
            return Err("--ready-timeout needs a condition: --ready-role and --ready-name, or --ready-text".to_string());
        }
        return Ok(None);
    }
    let shape_role = f.role.is_some() || f.name.is_some() || f.nth.is_some();
    if shape_role && f.text.is_some() {
        return Err(format!("{label} names both a role/name and a text; declare one condition, not two"));
    }
    if let Some(t) = &f.text {
        printable_ok(t, &format!("{label} text"), consts::READY_MAX_TEXT)?;
        return Ok(Some((Spec::Text(t.clone()), f.timeout)));
    }
    let (Some(role), Some(name)) = (&f.role, &f.name) else {
        return Err(format!("{label} needs both a role and a name (a role alone matches every control of that kind); or use {{text}}"));
    };
    let roles = readable_roles();
    if !roles.contains(&role.as_str()) {
        let first: Vec<&str> = roles.iter().take(6).copied().collect();
        return Err(format!(
            "{label} role {} is not one iris reads. It reads actionable and landmark roles ({}, ...); for rendered prose declare {{text}}",
            pystr::str_repr(&text::printable(role, Some(40)).into_string()),
            first.join(", ")
        ));
    }
    printable_ok(name, &format!("{label} name"), consts::READY_MAX_NAME)?;
    if name.as_str() != name.trim_matches(pystr::is_space) {
        return Err(format!("{label} name has surrounding whitespace, which an accessible name never carries, so it would match nothing"));
    }
    let mut nth = None;
    if let Some(t) = &f.nth {
        match t.parse::<i64>() {
            Ok(n) if (0..=consts::READY_MAX_NTH).contains(&n) => nth = Some(n),
            _ => return Err(format!("{label} nth must be a whole number from 0 to {}, got {t}", consts::READY_MAX_NTH)),
        }
    }
    Ok(Some((Spec::Role { role: role.clone(), name: name.clone(), nth }, f.timeout)))
}

/// `presence.describe`: the spec as a sentence names it, escaped and bounded.
#[must_use]
pub fn describe(spec: &Spec) -> String {
    match spec {
        Spec::Text(t) => format!("text \"{}\"", text::printable(t, Some(consts::READY_MAX_TEXT as usize + 20)).as_str()),
        Spec::Role { role, name, nth } => {
            let base = format!("{} \"{}\"", text::printable(role, Some(120)).as_str(), text::printable(name, Some(consts::READY_MAX_NAME as usize + 20)).as_str());
            match nth {
                None => base,
                Some(n) => format!("{base} (nth={n})"),
            }
        }
    }
}

/// `presence.sane_timeout`: a deadline iris can count down, in `[0, MAX_TIMEOUT]`; `None` is the default; a non-finite one is 0.
#[must_use]
pub fn sane_timeout(value: Option<f64>) -> f64 {
    match value {
        None => consts::READY_DEFAULT_TIMEOUT,
        Some(v) if v.is_finite() => v.min(consts::READY_MAX_TIMEOUT).max(0.0),
        Some(_) => 0.0,
    }
}

/// `presence.poll_timeout`: what one poll gives each page call: `left` seconds, held in `[floor, cap]`; NaN gets the short one.
#[must_use]
pub fn poll_timeout(left: f64) -> f64 {
    if left.is_nan() {
        return consts::READY_POLL_TIMEOUT_FLOOR;
    }
    left.min(consts::READY_POLL_TIMEOUT_CAP).max(consts::READY_POLL_TIMEOUT_FLOOR)
}

/// One reading of the predicate (`presence._reading`): `met` is true only on positive evidence.
#[derive(Clone, Debug, PartialEq)]
pub struct Reading {
    pub met: bool,
    pub reason: String,
    pub complete: Option<bool>,
    pub matches: Option<i64>,
}

impl Reading {
    #[must_use]
    pub fn new(met: bool, reason: &str, complete: Option<bool>, matches: Option<i64>) -> Reading {
        Reading { met, reason: text::printable(reason, Some(consts::READY_REASON_LIMIT as usize)).into_string(), complete, matches }
    }
}

/// What a readiness wait carries into a verdict (`ready`).
#[derive(Clone, Debug, PartialEq)]
pub struct Waited {
    pub asked: String,
    pub met: bool,
    pub waited_s: f64,
    pub polls: i64,
    pub timeout_s: f64,
    pub reason: String,
    pub complete: Option<bool>,
}

impl Waited {
    #[must_use]
    pub fn value(&self) -> Value {
        Value::Dict(vec![
            ("asked".to_string(), Value::Str(self.asked.clone())),
            ("met".to_string(), Value::Bool(self.met)),
            ("waited_s".to_string(), Value::Float(self.waited_s)),
            ("polls".to_string(), Value::Int(self.polls)),
            ("timeout_s".to_string(), Value::Float(self.timeout_s)),
            ("reason".to_string(), Value::Str(self.reason.clone())),
            ("complete".to_string(), self.complete.map_or(Value::Null, Value::Bool)),
        ])
    }
}

/// `ritual_attribution._ready_skipped`: the `ready` key of a run that did not wait, asked and NOT met, and why it was not evaluated. Not run when the sign-in or the `--after` flow already
/// say iris is not on the route: `judge` ranks those arms above `unverified:not-ready`, so the wait could not change the verdict and would only cost its deadline on the wrong page.
#[must_use]
pub fn skipped(spec: &Spec, timeout: Option<f64>, why: &str) -> Value {
    Value::Dict(vec![
        ("asked".to_string(), Value::Str(describe(spec))),
        ("met".to_string(), Value::Bool(false)),
        ("waited_s".to_string(), Value::Float(0.0)),
        ("polls".to_string(), Value::Int(0)),
        ("timeout_s".to_string(), Value::Float(sane_timeout(timeout))),
        ("reason".to_string(), Value::Str(format!("not evaluated: {why}, so iris is not on the page the condition describes"))),
        ("complete".to_string(), Value::Null),
        ("rewatched".to_string(), Value::Bool(false)),
    ])
}

/// `round(x, 2)`: correctly rounded, as Python's is.
fn round2(x: f64) -> f64 {
    format!("{x:.2}").parse().unwrap_or(x)
}

/// `presence.wait`: poll `read` until it is met or the deadline passes. ALWAYS reads at least once; the LAST reading decides, so a condition
/// that was true once and is not now is unmet. `read` is given the timeout each page call of that poll may take.
pub fn wait(spec: &Spec, timeout: Option<f64>, clock: &dyn Clock, read: &mut dyn FnMut(f64) -> Reading) -> Waited {
    wait_within(spec, timeout, consts::READY_MAX_TIMEOUT, clock, read)
}

/// [`wait`] with another ceiling: an app iris launches starts cold and may take longer than a served page does.
pub fn wait_within(spec: &Spec, timeout: Option<f64>, ceiling: f64, clock: &dyn Clock, read: &mut dyn FnMut(f64) -> Reading) -> Waited {
    let deadline_s = match timeout {
        Some(v) if v.is_finite() => v.min(ceiling).max(0.0),
        other => sane_timeout(other),
    };
    let began = clock.now();
    let mut polls = 0_i64;
    let mut step = consts::READY_FIRST_POLL;
    let last = loop {
        polls += 1;
        let reading = read(poll_timeout(deadline_s - (clock.now() - began)));
        // a cancelled call gets no further answer from the page, so waiting out the deadline only keeps the app up
        if reading.met || iris_cdp::cancelled() {
            break reading;
        }
        let left = deadline_s - (clock.now() - began);
        if left <= 0.0 {
            break reading;
        }
        clock.sleep(step.min(left));
        step = consts::READY_MAX_POLL.min(step * consts::READY_BACKOFF);
    };
    Waited { asked: describe(spec), met: last.met, waited_s: round2((clock.now() - began).max(0.0)), polls, timeout_s: deadline_s, reason: last.reason, complete: last.complete }
}

/// The settle budget a `rewatch` or a `--settle` is clamped to is the sampler's own (`observe.sane_settle`), re-exported where a reader of
/// the readiness code looks for it.
#[must_use]
pub fn settle_clamp(v: f64) -> f64 {
    sane_settle(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    struct Fake(Cell<f64>);
    impl Clock for Fake {
        fn now(&self) -> f64 {
            self.0.get()
        }
        fn sleep(&self, s: f64) {
            self.0.set(self.0.get() + s);
        }
        fn uniform(&self, low: f64, _high: f64) -> f64 {
            low
        }
    }

    fn flags(role: Option<&str>, name: Option<&str>, nth: Option<i64>, text: Option<&str>, timeout: Option<f64>) -> Flags {
        Flags { role: role.map(str::to_string), name: name.map(str::to_string), nth: nth.map(|n| n.to_string()), text: text.map(str::to_string), timeout }
    }

    #[test]
    fn a_timeout_with_no_condition_is_refused_and_nothing_declared_is_nothing() {
        assert_eq!(parse(&Flags::default()), Ok(None));
        assert_eq!(parse(&flags(None, None, None, None, Some(3.0))), Err("--ready-timeout needs a condition: --ready-role and --ready-name, or --ready-text".to_string()));
    }

    #[test]
    fn each_refusal_says_what_to_write_instead() {
        let why = |f: Flags| parse(&f).unwrap_err();
        assert_eq!(why(flags(Some("button"), None, None, None, None)), "--ready needs both a role and a name (a role alone matches every control of that kind); or use {text}");
        assert_eq!(why(flags(None, Some("Save"), None, None, None)), "--ready needs both a role and a name (a role alone matches every control of that kind); or use {text}");
        assert_eq!(why(flags(Some("button"), Some("Save"), None, Some("x"), None)), "--ready names both a role/name and a text; declare one condition, not two");
        assert_eq!(why(flags(None, None, None, Some("  "), None)), "--ready text is empty. An empty --ready text matches everything, which is no condition at all.");
        assert_eq!(why(flags(None, None, None, Some("a\nb"), None)), "--ready text carries a control, line-break or bidi character; write the plain visible text");
        assert!(why(flags(None, None, None, Some(&"x".repeat(201)), None)).starts_with("--ready text is 201 characters; the limit is 200"));
        assert_eq!(why(flags(Some("button"), Some(" Save"), None, None, None)), "--ready name has surrounding whitespace, which an accessible name never carries, so it would match nothing");
        assert_eq!(why(flags(Some("button"), Some("Save"), Some(100), None, None)), "--ready nth must be a whole number from 0 to 99, got 100");
        assert_eq!(why(flags(Some("button"), Some("Save"), Some(-1), None, None)), "--ready nth must be a whole number from 0 to 99, got -1");
        let role = why(flags(Some("paragraph"), Some("x"), None, None, None));
        assert_eq!(role, "--ready role 'paragraph' is not one iris reads. It reads actionable and landmark roles (DisclosureTriangle, alertdialog, banner, button, checkbox, combobox, ...); for rendered prose declare {text}");
    }

    #[test]
    fn a_good_spec_is_canonical_and_described_as_a_sentence() {
        let (spec, t) = parse(&flags(Some("button"), Some("Save"), Some(1), None, Some(2.5))).unwrap().unwrap();
        assert_eq!(t, Some(2.5));
        assert_eq!(describe(&spec), "button \"Save\" (nth=1)");
        assert_eq!(describe(&Spec::Text("Order confirmed".into())), "text \"Order confirmed\"");
    }

    #[test]
    fn the_deadline_is_clamped_and_a_non_finite_one_is_do_not_wait() {
        assert_eq!(sane_timeout(None), 5.0);
        assert_eq!(sane_timeout(Some(500.0)), 30.0);
        assert_eq!(sane_timeout(Some(-4.0)), 0.0);
        assert_eq!(sane_timeout(Some(f64::NAN)), 0.0);
        assert_eq!(sane_timeout(Some(f64::INFINITY)), 0.0);
        assert_eq!(poll_timeout(0.04), 1.0);
        assert_eq!(poll_timeout(9.0), 2.0);
        assert_eq!(poll_timeout(1.5), 1.5);
        assert_eq!(poll_timeout(f64::NAN), 1.0);
    }

    #[test]
    fn a_wait_always_reads_once_even_at_zero_seconds_and_a_met_reading_ends_it() {
        let clock = Fake(Cell::new(0.0));
        let spec = Spec::Text("x".into());
        let mut reads = 0;
        let w = wait(&spec, Some(0.0), &clock, &mut |_| {
            reads += 1;
            Reading::new(false, "not yet", Some(true), None)
        });
        assert_eq!((w.polls, w.met, reads), (1, false, 1));
        let w = wait(&spec, Some(5.0), &clock, &mut |_| Reading::new(true, "ok", None, Some(1)));
        assert_eq!((w.polls, w.met, w.reason.as_str()), (1, true, "ok"));
    }

    #[test]
    fn the_poll_rhythm_backs_off_from_the_first_poll_to_the_cap_and_the_count_stays_inside_the_recorded_bound() {
        // a page that is never ready, with free reads: the rhythm is 0.1, 0.15, 0.225, 0.3375, then 0.5 s
        for (timeout, bound) in [(0.5, 6_i64), (1.0, 11), (5.0, 51)] {
            let clock = Fake(Cell::new(100.0));
            let w = wait(&Spec::Text("x".into()), Some(timeout), &clock, &mut |_| Reading::new(false, "no", Some(true), None));
            assert!(w.polls >= 1 && w.polls <= bound, "{timeout}s: {} polls, bound {bound}", w.polls);
            assert!(!w.met);
            assert!(w.waited_s >= timeout, "a never-ready page pays its whole deadline: {}", w.waited_s);
        }
        let clock = Fake(Cell::new(0.0));
        let w = wait(&Spec::Text("x".into()), Some(5.0), &clock, &mut |_| Reading::new(false, "no", None, None));
        assert_eq!(w.polls, 14, "0.1 + 0.15 + 0.225 + 0.3375 + 0.5 per poll after: the count the rhythm gives with free reads");
    }

    #[test]
    fn the_last_reading_decides() {
        let clock = Fake(Cell::new(0.0));
        let mut n = 0;
        let w = wait(&Spec::Text("x".into()), Some(1.0), &clock, &mut |_| {
            n += 1;
            Reading::new(n == 2, if n == 2 { "was true once" } else { "no" }, None, None)
        });
        assert!(w.met && w.polls == 2, "a met reading ends the wait at once");
    }
}
