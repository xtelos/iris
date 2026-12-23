//! A pass that only happens 7 times in 10 is not a pass (`iris/stability.py`, P8-31).
//!
//! Every browser tool reruns TESTS. None of them reports the reproducibility of its own VERDICT as part of that verdict. `--repeat N` is the
//! WITHIN-RUN question: N cold runs of one command, and the answer is the WORST verdict seen, with the distribution beside it. There is no
//! cross-run ledger (I-8): nothing here is stored, and a second `iris shoot` does not know about the first.
//!
//! THE REPORTED VERDICT IS THE WORST ONE SEEN, not the modal one and not the best. Reporting the mode of 7 passes and 3 unverifieds is reporting a pass
//! 70% of the time about a route iris could not vouch for 30% of the time, a false green in exact proportion to the flake.
//!
//! WHAT A REPEAT CANNOT SEE is said in the result rather than left to be assumed, and it is the OPPOSITE of what a reader would guess: every run is a
//! COLD START (a new browser, a new profile directory), so a repeat sees first-load flakes well and is blind by construction to anything that needs a
//! SECOND visit (a stale service worker, a self-poisoning cache, persisted onboarding state).

use iris_verdict::{pystr, State, Value, ARM_ORDER};

use crate::consts::STABILITY_MAX_RUNS;

/// `stability.sane_runs`: `(n, note)` for a caller-chosen repeat count. Never panics. Every numeric iris accepts gets the finite check AND a clamp,
/// non-finite first: this repo has paid for both halves separately (`--settle nan` was an infinite loop; `pixel_fraction: Infinity` answered
/// `visual-match` over a million differing pixels because a clamp with no finiteness check sends `inf` to "accept everything").
///
/// `runs` is the flag as argparse's `type=float` read it; `None` is "no `--repeat`".
#[must_use]
pub fn sane_runs(runs: Option<f64>) -> (i64, Option<String>) {
    let Some(runs) = runs else { return (1, None) };
    if !runs.is_finite() {
        return (1, Some(format!("the repeat count {} is not a finite number, so iris ran once", pystr::float_repr(runs))));
    }
    // `int(runs)` truncates toward zero; a float far past an i64 saturates, which is above the ceiling either way
    let n = runs.trunc();
    if n < 1.0 {
        return (1, Some(format!("the repeat count {} is below 1, so iris ran once", pystr::float_repr(runs))));
    }
    if n > STABILITY_MAX_RUNS as f64 {
        return (STABILITY_MAX_RUNS, Some(format!("the repeat count {} is above the ceiling of {STABILITY_MAX_RUNS}, so iris ran {STABILITY_MAX_RUNS} times", pystr::float_repr(runs))));
    }
    (n as i64, None)
}

/// `ritual._COMPARE_RANK`.
const COMPARE_RANK: [&str; 4] = ["unreachable", "fail:", "unverified", "unverifiable:"];

/// `ritual.verdict_severity`: `(band, arm position)`. Lower is worse; `pass` is best; an unknown word sorts last.
#[must_use]
pub fn verdict_severity(verdict: &str) -> (usize, usize) {
    if verdict == "pass" {
        return (COMPARE_RANK.len() + 1, 0);
    }
    let band = COMPARE_RANK.iter().position(|p| verdict == *p || verdict.starts_with(p)).unwrap_or(COMPARE_RANK.len());
    let arm = ARM_ORDER.iter().position(|s: &State| s.word() == verdict).unwrap_or(ARM_ORDER.len());
    (band, arm)
}

/// `ritual.worst_verdict`: the verdict a reader should act on first. `pass` only when all of them are (and when there are none).
#[must_use]
pub fn worst_verdict(verdicts: &[String]) -> String {
    verdicts.iter().min_by_key(|v| verdict_severity(v)).map_or_else(|| "pass".to_string(), Clone::clone)
}

/// `stability.distribution`: `{verdict: count}`, worst first, so a reader sees the finding before the noise.
#[must_use]
pub fn distribution(verdicts: &[String]) -> Vec<(String, i64)> {
    let mut counts: Vec<(String, i64)> = Vec::new();
    for v in verdicts {
        match counts.iter_mut().find(|(k, _)| k == v) {
            Some(slot) => slot.1 += 1,
            None => counts.push((v.clone(), 1)),
        }
    }
    counts.sort_by(|a, b| verdict_severity(&a.0).cmp(&verdict_severity(&b.0)).then_with(|| a.0.cmp(&b.0)));
    counts
}

/// `stability.summarise`'s `blind_to`.
pub const BLIND_TO: &str = "every run is a cold start (new browser, new profile dir), so this cannot see a flake that needs a SECOND visit: a stale service worker, a self-poisoning cache, persisted onboarding state";

/// The stability half of a repeated run: what to report and what it cannot see. `{verdict, stable, runs, distribution, blind_to, note}`: `verdict`
/// is the WORST seen and `stable` is whether every run agreed (`null` with no run: there is no agreement to report over nothing).
#[must_use]
pub fn summarise(verdicts: &[String], note: Option<&str>) -> Value {
    let counts = distribution(verdicts);
    let worst = if verdicts.is_empty() { "unverified".to_string() } else { worst_verdict(verdicts) };
    Value::Dict(vec![
        ("verdict".to_string(), Value::Str(worst)),
        ("stable".to_string(), if verdicts.is_empty() { Value::Null } else { Value::Bool(counts.len() <= 1) }),
        ("runs".to_string(), Value::Int(verdicts.len() as i64)),
        ("distribution".to_string(), Value::Dict(counts.into_iter().map(|(k, c)| (k, Value::Int(c))).collect())),
        ("blind_to".to_string(), Value::Str(BLIND_TO.to_string())),
        ("note".to_string(), note.map_or(Value::Null, |n| Value::Str(n.to_string()))),
    ])
}

/// `stability.reason`: one sentence a human or an agent can act on.
#[must_use]
pub fn reason(summary: &Value) -> String {
    let runs = match summary.get("runs") {
        Some(Value::Int(n)) => *n,
        _ => 0,
    };
    let note = summary.get("note").and_then(Value::as_str).filter(|n| !n.is_empty());
    if runs == 0 {
        // `n = runs or 1` turned zero runs into "1/1 runs agreed" (T-16): a repeat that measured nothing read as the best possible stability result
        let mut body = "0 runs completed, so nothing was measured: this says nothing about whether the route is stable".to_string();
        if let Some(n) = note {
            body.push_str("; ");
            body.push_str(n);
        }
        return body;
    }
    let mut body = if summary.get("stable") == Some(&Value::Bool(true)) {
        format!("{runs}/{runs} runs agreed")
    } else {
        // THE SPLIT IS THE FINDING: "pass (7/10, 3/10 unverified)" is the whole point of the command
        let split: Vec<String> = match summary.get("distribution") {
            Some(Value::Dict(items)) => items.iter().map(|(v, c)| format!("{}/{runs} {v}", if let Value::Int(c) = c { *c } else { 0 })).collect(),
            _ => Vec::new(),
        };
        format!("UNSTABLE across {runs} runs: {}", split.join(", "))
    };
    if let Some(n) = note {
        body.push_str("; ");
        body.push_str(n);
    }
    if let Some(blind) = summary.get("blind_to").and_then(Value::as_str).filter(|b| !b.is_empty()) {
        body.push_str("; ");
        body.push_str(blind);
    }
    body
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| (*w).to_string()).collect()
    }

    #[test]
    fn a_repeat_count_is_clamped_and_non_finite_first() {
        assert_eq!(sane_runs(None), (1, None));
        assert_eq!(sane_runs(Some(3.0)), (3, None));
        assert_eq!(sane_runs(Some(2.9)), (2, None), "int() truncates");
        assert_eq!(sane_runs(Some(f64::NAN)), (1, Some("the repeat count nan is not a finite number, so iris ran once".to_string())));
        assert_eq!(sane_runs(Some(f64::INFINITY)).0, 1, "inf is not 'as many as allowed'");
        assert_eq!(sane_runs(Some(f64::NEG_INFINITY)).0, 1);
        assert_eq!(sane_runs(Some(0.0)), (1, Some("the repeat count 0.0 is below 1, so iris ran once".to_string())));
        assert_eq!(sane_runs(Some(-1.0)).0, 1);
        assert_eq!(sane_runs(Some(0.9)).0, 1, "a fraction truncates to 0, below 1");
        assert_eq!(sane_runs(Some(1e9)), (50, Some("the repeat count 1000000000.0 is above the ceiling of 50, so iris ran 50 times".to_string())));
        assert_eq!(sane_runs(Some(1e300)).0, 50);
        assert_eq!(sane_runs(Some(50.0)), (50, None));
    }

    #[test]
    fn the_worst_verdict_wins_and_pass_only_when_all_pass() {
        assert_eq!(worst_verdict(&v(&["pass", "pass"])), "pass");
        assert_eq!(worst_verdict(&v(&["pass", "unverified:unsettled", "pass"])), "unverified:unsettled");
        assert_eq!(worst_verdict(&v(&["unverified:unsettled", "fail:console", "pass"])), "fail:console", "a fail outranks an unverified");
        assert_eq!(worst_verdict(&v(&["fail:console", "fail:network"])), "fail:network", "the arm order breaks a tie inside a band");
        assert_eq!(worst_verdict(&v(&["pass", "fail:status"])), "fail:status");
        assert_eq!(worst_verdict(&[]), "pass");
        assert!(verdict_severity("some-new-word") > verdict_severity("fail:blank"), "an unknown word sorts last of the bands, never first");
    }

    #[test]
    fn the_split_is_the_finding() {
        let words = v(&["pass", "unverified:unsettled", "pass"]);
        let summary = summarise(&words, None);
        assert_eq!(summary.get("verdict").and_then(Value::as_str), Some("unverified:unsettled"));
        assert_eq!(summary.get("stable"), Some(&Value::Bool(false)));
        let r = reason(&summary);
        assert!(r.starts_with("UNSTABLE across 3 runs: 1/3 unverified:unsettled, 2/3 pass; every run is a cold start"), "{r}");
        let agreed = summarise(&v(&["pass", "pass"]), Some("a note"));
        assert_eq!(reason(&agreed), format!("2/2 runs agreed; a note; {BLIND_TO}"));
    }

    #[test]
    fn zero_runs_is_never_one_of_one_agreed() {
        let none = summarise(&[], Some("n"));
        assert_eq!((none.get("stable"), none.get("verdict").and_then(Value::as_str)), (Some(&Value::Null), Some("unverified")));
        assert_eq!(reason(&none), "0 runs completed, so nothing was measured: this says nothing about whether the route is stable; n");
    }
}
