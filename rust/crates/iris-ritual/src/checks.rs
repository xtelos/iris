//! The page-reading checks, each registered with a planted-defect proof (TR-07, `iris/checks.py`, P8-29).
//!
//! A `fail:` is a positive claim about somebody's app, and the checks make it from a reading iris took of the page: contrast against
//! WCAG, overflow against the viewport, a control under another element, an image that did not decode, a control that announces as
//! nothing. A check that has never been seen to fire on a page that really has the defect, and to stay quiet on the same page without it, is
//! a claim nobody measured: every check ships a must-fail page (one per defect class it claims) and a must-pass twin, and may not report
//! `fail:` without them.
//!
//! WHAT THE REGISTRY ENFORCES, in code rather than in prose:
//!
//! * [`gate`] is called on every verdict the judge is about to return. A `fail:` from a registered check whose fixture file is gone is
//!   rewritten to `unverified` (arm `unverified:unproven-check`) and the reason says why: a missing fixture is a missing proof, and an
//!   unproven check can say "I could not tell", never "your page is broken". An ADVISORY finding whose fixture is gone is marked
//!   `unproven` on its own record and on the sentence, never dropped.
//! * [`assert_fixtures`] fails when any registered fixture file is absent.
//! * [`prove_check`] loads both fixtures through the REAL verify, never a stub, and a check is `proven` only when EVERY must-fail page
//!   returns exactly its own `fail:` AND the must-pass twin returns `pass` ([`judge_proof`]).
//!
//! THE FOUR OUTCOMES follow `iris prove`'s vocabulary: `proven`, `not-proven` (a fixture got the wrong verdict, which is the finding) and
//! `blind` (iris could not look: an `unverified` or `unreachable` verdict says nothing about the check either way). `iris checks` exits 0
//! (all proven), 1 (one not proven) or 2 (blind, or an unknown check name), as `python3 -m iris.checks` does (SPEC C-26).
//!
//! NOT A VERDICT PATH. Nothing here changes what the judge says about a real page: [`gate`] is a no-op unless a fixture file is missing.

use std::path::{Path, PathBuf};

use iris_script::pyrepr;
use iris_state::json;
use iris_verdict::Value;

use crate::graduation::{self, Ctx};

/// `checks.SETTLE`: the settle budget every proof asks for, so one run shape serves all five.
pub const SETTLE: f64 = 3.0;

/// A `ritual.verify` keyword argument a check switches on.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kw {
    Bool(bool),
    Float(f64),
}

/// One registered check, as the Python's `Check` holds it.
#[derive(Clone, Copy, Debug)]
pub struct Spec {
    pub name: &'static str,
    /// The verdict this check emits when it fires.
    pub fail_verdict: &'static str,
    /// The keyword arguments of the verify that turn the check on and let it speak.
    pub kwargs: &'static [(&'static str, Kw)],
    /// What it reads, in one sentence.
    pub covers: &'static str,
    /// What it structurally cannot see.
    pub cannot_see: &'static [&'static str],
    pub fixtures_fail: &'static [&'static str],
    pub fixtures_pass: &'static str,
}

impl Spec {
    /// `{"fail": [...], "pass": ...}` as the `--list` table prints it.
    #[must_use]
    pub fn fixtures_value(&self) -> Value {
        Value::Dict(vec![
            ("fail".to_string(), Value::List(self.fixtures_fail.iter().map(|f| Value::Str((*f).to_string())).collect())),
            ("pass".to_string(), Value::Str(self.fixtures_pass.to_string())),
        ])
    }

    #[must_use]
    pub fn setting(&self, key: &str) -> Option<Kw> {
        self.kwargs.iter().find(|(k, _)| *k == key).map(|(_, v)| *v)
    }
}

/// The registry, one entry per check (`names()` sorts).
pub const REGISTRY: &[Spec] = &[
    Spec {
        name: "contrast",
        fail_verdict: "fail:contrast",
        kwargs: &[("settle", Kw::Float(3.0)), ("contrast_arms", Kw::Bool(true))],
        covers: "text whose colour against the colour PAINTED behind it (read from the capture) is below WCAG 2.2 SC 1.4.3: 4.5:1, or 3:1 for large text",
        cannot_see: &[
            "text over a gradient, photograph or video (no single backdrop, reported `unmeasured`, never guessed)",
            "text under a partly transparent ancestor",
            "text outside the layout viewport, which the capture does not hold",
            "non-text contrast (icons, borders, focus rings), SC 1.4.11",
        ],
        fixtures_fail: &["contrast.must-fail.html"],
        fixtures_pass: "contrast.must-pass.html",
    },
    Spec {
        name: "images",
        fail_verdict: "fail:images",
        kwargs: &[("settle", Kw::Float(3.0))],
        covers: "an `<img>` that finished loading and decoded to nothing (complete, visible, naturalWidth 0), served 200 with undecodable bytes or as a malformed data: URI",
        cannot_see: &[
            "an image missing its alt text (that is `unlabeled`, which reads the accessibility tree)",
            "CSS background images, deliberately: nothing in the DOM says one failed",
            "a broken image on another host (reported by name, never failed on)",
            "an `<img>` with no src, one nobody can see, and a 1x1 beacon, all excluded",
            "an image that is merely small, or stretched, or the wrong picture",
        ],
        fixtures_fail: &["images.must-fail.html"],
        fixtures_pass: "images.must-pass.html",
    },
    Spec {
        name: "occluded",
        fail_verdict: "fail:occluded",
        kwargs: &[("settle", Kw::Float(3.0))],
        covers: "a visible control that none of fifteen probed points inside its box can reach (each hit-tests to another element), and that stays covered after a scroll",
        cannot_see: &[
            "a cover that appears only on hover, focus or a later interaction",
            "controls below the fold (counted, not tested)",
            "a control covered only partly: one clickable point clears it",
            "controls inside a frame iris did not read (a cross-origin or sandboxed one)",
            "a cover the page EMBEDDING a frame draws over the frame's controls is seen only from the top document and only NAMED (`partly_read`, on a pass too), never a finding: the scroll that tells a sticky header from a cover is not made for it, and a control below the top page's fold is not tested against it",
        ],
        fixtures_fail: &["occluded.must-fail.html"],
        fixtures_pass: "occluded.must-pass.html",
    },
    Spec {
        name: "overflow",
        fail_verdict: "fail:overflow",
        kwargs: &[("settle", Kw::Float(3.0))],
        covers: "the DOCUMENT being wider than the viewport, so part of the page is reachable only by panning sideways, and the same of any same-origin frame iris can read",
        cannot_see: &[
            "content clipped inside an inner scroll container (the document does not overflow, so the check reads zero)",
            "a cross-origin or sandboxed frame's own document (unread: named in the `frames` reading, and a pass is demoted only when such frames dominate the viewport)",
            "a page designed to scroll sideways, such as a kanban board (it fires; a profile declares `scrolls_horizontally`)",
            "overflow that appears only at another viewport width (use --widths)",
        ],
        fixtures_fail: &["overflow.must-fail.html"],
        fixtures_pass: "overflow.must-pass.html",
    },
    Spec {
        name: "unlabeled",
        fail_verdict: "fail:unlabeled",
        kwargs: &[("settle", Kw::Float(3.0)), ("a11y_arms", Kw::Bool(true))],
        covers: "a button, link or form field the accessibility tree gives no accessible name, and an informative image with none (decorative `alt=\"\"` never reaches the tree, so it is excluded by construction)",
        cannot_see: &[
            "a name that exists and is wrong or useless (`aria-label=\"button\"`)",
            "a `placeholder` standing in for a label: chrome counts it as a name",
            "controls in a frame iris could not read (counted as unread)",
            "anything not in the accessibility tree at all, which is chrome's call",
        ],
        fixtures_fail: &["unlabeled.button.must-fail.html", "unlabeled.field.must-fail.html"],
        fixtures_pass: "unlabeled.must-pass.html",
    },
];

/// `names()`: every registered check, sorted.
#[must_use]
pub fn names() -> Vec<&'static str> {
    let mut v: Vec<&'static str> = REGISTRY.iter().map(|s| s.name).collect();
    v.sort_unstable();
    v
}

/// `get(name)`.
#[must_use]
pub fn get(name: &str) -> Option<&'static Spec> {
    REGISTRY.iter().find(|s| s.name == name)
}

/// `by_verdict(verdict)`: the fail-capable check that emits this verdict.
#[must_use]
pub fn by_verdict(verdict: &str) -> Option<&'static Spec> {
    REGISTRY.iter().find(|s| s.fail_verdict == verdict)
}

/// `all_kwargs()`: every check switched on at once, for the cross-check.
#[must_use]
pub fn all_kwargs() -> Vec<(&'static str, Kw)> {
    let mut merged: Vec<(&'static str, Kw)> = Vec::new();
    for s in REGISTRY {
        for (k, v) in s.kwargs {
            match merged.iter_mut().find(|(x, _)| x == k) {
                Some(slot) => slot.1 = *v,
                None => merged.push((k, *v)),
            }
        }
    }
    merged
}

/// `fixture_files(name)`: `(kind, filename, path)` for each must-fail page and the must-pass twin.
#[must_use]
pub fn fixture_files(spec: &Spec, dir: &Path) -> Vec<(&'static str, &'static str, PathBuf)> {
    let mut rows: Vec<(&'static str, &'static str, PathBuf)> = spec.fixtures_fail.iter().map(|f| ("fail", *f, dir.join(f))).collect();
    rows.push(("pass", spec.fixtures_pass, dir.join(spec.fixtures_pass)));
    rows
}

/// `missing_fixtures(name)`: every registered fixture file of the check that is absent.
#[must_use]
pub fn missing_fixtures(spec: &Spec, dir: &Path) -> Vec<PathBuf> {
    fixture_files(spec, dir).into_iter().filter(|(_, _, p)| !crate::assets::is_file(p)).map(|(_, _, p)| p).collect()
}

/// A registered fixture file is absent: the checks that lost their proof, each named.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryError(pub String);

/// `assert_fixtures()`: Err if ANY registered fixture file is absent. Names every one that is.
///
/// # Errors
/// At least one planted-defect fixture is missing.
pub fn assert_fixtures(dir: &Path) -> Result<(), RegistryError> {
    let mut gone: Vec<String> = Vec::new();
    for name in names() {
        let spec = get(name).expect("a registered name");
        for p in missing_fixtures(spec, dir) {
            gone.push(format!("{name}: {}", p.file_name().map_or(String::new(), |f| f.to_string_lossy().into_owned())));
        }
    }
    if gone.is_empty() {
        Ok(())
    } else {
        Err(RegistryError(format!("planted-defect fixture(s) missing, so these checks may not report `fail`: {}", gone.join("; "))))
    }
}

fn basenames(paths: &[PathBuf]) -> String {
    paths.iter().map(|p| p.file_name().map_or(String::new(), |f| f.to_string_lossy().into_owned())).collect::<Vec<_>>().join(", ")
}

/// `gate(out)`: rewrite a `fail:` whose check has lost its proof. Mutates `out`.
///
/// An ADVISORY finding (TR-08) is a `fail:` shape too, so one whose fixture is gone is marked unproven in its own record and on the
/// sentence, never dropped. THE ARM FOLLOWS THE VERDICT: a result stamped with the `fail:` arm it just lost gets `unverified:unproven-check`.
pub fn gate(out: &mut Value, dir: &Path) {
    if let Some(Value::List(advisories)) = out.get("advisories").cloned() {
        let mut marked = advisories.clone();
        let mut changed = false;
        for adv in &mut marked {
            let chk = adv.get("check").and_then(Value::as_str).and_then(get);
            let gone = chk.map(|c| missing_fixtures(c, dir)).unwrap_or_default();
            let already = adv.get("unproven").is_some_and(|v| crate::ax::truthy(Some(v)));
            if let (false, false, Some(c)) = (gone.is_empty(), already, chk) {
                adv.insert("unproven", Value::Bool(true));
                let was = out.get("reason").map_or_else(|| "None".to_string(), pyrepr::str_of);
                out.insert("reason", Value::Str(format!("{was} (the advisory from {} is UNPROVEN: its planted-defect fixture {} is missing)", c.name, basenames(&gone))));
                changed = true;
            }
        }
        if changed {
            out.insert("advisories", Value::List(marked));
        }
    }
    let Some(chk) = out.get("verdict").and_then(Value::as_str).and_then(by_verdict) else { return };
    let gone = missing_fixtures(chk, dir);
    if gone.is_empty() {
        return;
    }
    let was = out.get("reason").map_or_else(|| "None".to_string(), pyrepr::str_of);
    out.insert(
        "reason",
        Value::Str(format!(
            "iris would report {} here ({was}), but its planted-defect fixture {} is missing, so nothing has shown this check can tell a broken page from a sound one and it may not assert a failure. Read the capture; restore iris/planted/ to get the verdict back",
            chk.fail_verdict,
            basenames(&gone)
        )),
    );
    out.insert("verdict", Value::Str("unverified".to_string()));
    if out.get("arm").is_some() {
        out.insert("arm", Value::Str(iris_verdict::arms::UNPROVEN_CHECK_ARM.word().to_string()));
    }
}

/// The outcome of one proof's judgement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proof {
    Proven,
    NotProven,
    Blind,
}

impl Proof {
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Proof::Proven => "proven",
            Proof::NotProven => "not-proven",
            Proof::Blind => "blind",
        }
    }
}

/// `judge_proof(chk, fail_verdict, pass_verdict)`: `(state, reason)` for one proof. Pure, so the rule is testable without a browser.
///
/// `fails` is the verdict of each must-fail page: EVERY one must be the check's own `fail:`. One page that does not fire is a defect class
/// the check cannot see, whatever the others say.
#[must_use]
pub fn judge_proof(chk: &Spec, fails: &[Option<String>], pass_verdict: Option<&str>) -> (Proof, String) {
    let blind = |v: Option<&str>| v.is_none_or(|v| v == "unreachable" || v.starts_with("unverified"));
    if fails.is_empty() || fails.iter().any(|v| blind(v.as_deref())) || blind(pass_verdict) {
        let said = if fails.is_empty() { "nothing".to_string() } else { fails.iter().map(|v| v.clone().unwrap_or_else(|| "None".to_string())).collect::<Vec<_>>().join(", ") };
        return (
            Proof::Blind,
            format!("iris could not look at a fixture (must-fail said {said}, must-pass said {}), which proves nothing about {} either way", pass_verdict.unwrap_or("None"), chk.name),
        );
    }
    let wrong: Vec<&str> = fails.iter().filter_map(|v| v.as_deref()).filter(|v| *v != chk.fail_verdict).collect();
    if !wrong.is_empty() {
        return (
            Proof::NotProven,
            format!("{} of {} must-fail page(s) returned {}, not {}: this check does not catch its own planted defect", wrong.len(), fails.len(), wrong.join(", "), chk.fail_verdict),
        );
    }
    if pass_verdict != Some("pass") {
        return (Proof::NotProven, format!("the must-pass page returned {}, not pass: this check fires on a page without the defect", pass_verdict.unwrap_or("None")));
    }
    (Proof::Proven, format!("the must-fail page returned {} and its defect-free twin returned pass", chk.fail_verdict))
}

/// What a verify of one fixture said: the verdict and the reason, the two fields the proof reads.
#[derive(Clone, Debug, PartialEq)]
pub struct Verified {
    pub verdict: Option<String>,
    pub reason: Value,
}

/// The seam between the proof and a browser: one fixture, run through the REAL verify with the check's keyword arguments.
pub trait FixtureRunner {
    fn run(&mut self, filename: &str, spec: &Spec) -> Verified;
}

/// `prove_check(name, ...)`: run one check's fixtures through the real verify and judge them.
pub fn prove_check(ctx: &Ctx<'_>, spec: &Spec, runner: &mut dyn FixtureRunner) -> Value {
    let mut run = |filename: &str| -> (Value, Option<String>) {
        let v = runner.run(filename, spec);
        (Value::Dict(vec![("fixture".to_string(), Value::Str(filename.to_string())), ("verdict".to_string(), v.verdict.clone().map_or(Value::Null, Value::Str)), ("reason".to_string(), v.reason)]), v.verdict)
    };
    let fail_rows: Vec<(Value, Option<String>)> = spec.fixtures_fail.iter().map(|f| run(f)).collect();
    let (pass_row, pass_verdict) = run(spec.fixtures_pass);
    let verdicts: Vec<Option<String>> = fail_rows.iter().map(|(_, v)| v.clone()).collect();
    let (state, reason) = judge_proof(spec, &verdicts, pass_verdict.as_deref());
    let st = graduation::status(ctx, spec.name);
    Value::Dict(vec![
        ("check".to_string(), Value::Str(spec.name.to_string())),
        ("state".to_string(), Value::Str(state.word().to_string())),
        ("reason".to_string(), Value::Str(reason)),
        ("expected".to_string(), Value::Str(spec.fail_verdict.to_string())),
        ("must_fail".to_string(), Value::List(fail_rows.into_iter().map(|(r, _)| r).collect())),
        ("must_pass".to_string(), pass_row),
        ("graduated".to_string(), Value::Bool(st.state == "graduated")),
        ("graduation".to_string(), Value::Str(st.state.to_string())),
    ])
}

/// A blind row: nothing was looked at.
#[must_use]
pub fn blind_row(spec: &Spec, reason: &str) -> Value {
    Value::Dict(vec![
        ("check".to_string(), Value::Str(spec.name.to_string())),
        ("state".to_string(), Value::Str("blind".to_string())),
        ("expected".to_string(), Value::Str(spec.fail_verdict.to_string())),
        ("reason".to_string(), Value::Str(reason.to_string())),
    ])
}

/// `main`'s exit code over the rows: 1 if any is `not-proven`, else 2 if any is `blind`, else 0.
#[must_use]
pub fn exit_code(rows: &[Value]) -> i32 {
    let has = |w: &str| rows.iter().any(|r| r.get("state").and_then(Value::as_str) == Some(w));
    if has("not-proven") {
        1
    } else if has("blind") {
        2
    } else {
        0
    }
}

/// `main --list`: the check table.
#[must_use]
pub fn list_table(ctx: &Ctx<'_>) -> String {
    let rows: Vec<Value> = names()
        .into_iter()
        .filter_map(get)
        .map(|c| {
            let st = graduation::status(ctx, c.name);
            Value::Dict(vec![
                ("check".to_string(), Value::Str(c.name.to_string())),
                ("fail_verdict".to_string(), Value::Str(c.fail_verdict.to_string())),
                ("graduated".to_string(), Value::Bool(st.state == "graduated")),
                ("graduation".to_string(), Value::Str(st.state.to_string())),
                ("blocks".to_string(), Value::Bool(graduation::blocks(ctx, c.name))),
                ("fixtures".to_string(), c.fixtures_value()),
                ("cannot_see".to_string(), Value::List(c.cannot_see.iter().map(|s| Value::Str((*s).to_string())).collect())),
            ])
        })
        .collect();
    format!("{}\n", json::dumps_indent2(&Value::List(rows)))
}

/// The unknown-name refusal of `main`.
#[must_use]
pub fn unknown_message(unknown: &[&str]) -> String {
    format!("unknown check(s): {} (known: {})\n", unknown.join(", "), names().join(", "))
}
