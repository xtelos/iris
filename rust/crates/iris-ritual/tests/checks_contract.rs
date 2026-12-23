//! P8-29: the registry, the gate, the proof's judgement and the graduation ledger held to the frozen Python's answers.
//!
//! The oracle is `tests/data/checks-contract.json`, written by `conformance/tools/checks_contract.py` from the real `iris/checks.py` and
//! `iris/graduation.py` (a recording: this test runs no Python; the planted pages are the ones compiled into the binary; the clock pinned at 2026-11-23T12:00:00Z, which this file pins too). Every message is compared exactly: a
//! ledger error is the sentence a reader acts on.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use iris_ritual::checks::{self, Kw, Proof};
use iris_ritual::graduation::{self, Ctx};
use iris_state::json;
use iris_verdict::Value;

fn data() -> Value {
    json::loads(include_bytes!("data/checks-contract.json")).expect("the contract file parses")
}

fn pinned() -> i64 {
    graduation::days_from_civil(2026, 11, 23) * 86_400 + 12 * 3600
}

fn rows<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    match v.get(key) {
        Some(Value::List(l)) => l,
        other => panic!("{key} is not a list: {other:?}"),
    }
}

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or_else(|| panic!("{key} is not a string in {v:?}"))
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("iris-p829-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A checkout stand-in: the `fixture wrong hash` row names `iris/__init__.py`, a file that must EXIST in the checkout (the check is "its hash differs", not "it is gone"), so the root the ledger is
/// judged against holds a file of that name. Its content is anything but what the row's hash says.
fn checkout_with_a_page() -> PathBuf {
    let root = tmp("checkout");
    std::fs::create_dir_all(root.join("iris")).unwrap();
    std::fs::write(root.join("iris/__init__.py"), b"\"\"\"a stand-in for the page the row names\"\"\"\n").unwrap();
    root
}

fn with_ctx<T>(ledger: &Path, f: impl FnOnce(&Ctx<'_>) -> T) -> T {
    let env: HashMap<String, String> = HashMap::new();
    let mut ctx = Ctx::new(&env, ledger.to_path_buf(), iris_ritual::assets::planted_dir(), checkout_with_a_page());
    ctx.now = pinned;
    f(&ctx)
}

fn strings(v: &Value) -> Vec<String> {
    match v {
        Value::List(l) => l.iter().map(|x| x.as_str().expect("a string").to_string()).collect(),
        _ => panic!("not a list"),
    }
}

#[test]
fn the_registry_is_the_pythons_table() {
    let d = data();
    let table = rows(&d, "registry");
    assert_eq!(table.len(), checks::REGISTRY.len());
    assert_eq!(checks::names(), table.iter().map(|r| s(r, "check")).collect::<Vec<_>>());
    for row in table {
        let spec = checks::get(s(row, "check")).expect("a registered check");
        assert_eq!(spec.fail_verdict, s(row, "fail_verdict"));
        assert_eq!(spec.covers, s(row, "covers"));
        assert_eq!(spec.cannot_see.iter().map(|x| (*x).to_string()).collect::<Vec<_>>(), strings(row.get("cannot_see").unwrap()));
        let fixtures = row.get("fixtures").unwrap();
        assert_eq!(spec.fixtures_fail.iter().map(|x| (*x).to_string()).collect::<Vec<_>>(), strings(fixtures.get("fail").unwrap()));
        assert_eq!(spec.fixtures_pass, s(fixtures, "pass"));
        let Some(Value::Dict(kw)) = row.get("kwargs") else { panic!("kwargs") };
        assert_eq!(spec.kwargs.len(), kw.len(), "{}", spec.name);
        for (k, v) in kw {
            let want = match v {
                Value::Bool(b) => Kw::Bool(*b),
                Value::Float(f) => Kw::Float(*f),
                other => panic!("{other:?}"),
            };
            assert_eq!(spec.setting(k), Some(want), "{} {k}", spec.name);
        }
        assert_eq!(spec.fixtures_value(), *fixtures);
    }
    // `all_kwargs` merges every check's switches (the cross-check turns all five on at once)
    let merged = checks::all_kwargs();
    assert!(merged.contains(&("settle", Kw::Float(3.0))) && merged.contains(&("contrast_arms", Kw::Bool(true))) && merged.contains(&("a11y_arms", Kw::Bool(true))));
}

#[test]
fn the_constants_and_the_grandfather_list_are_the_pythons() {
    let d = data();
    let c = d.get("constants").unwrap();
    assert_eq!(c.get("threshold"), Some(&Value::Int(graduation::THRESHOLD)));
    assert_eq!(c.get("min_clean"), Some(&Value::Int(graduation::MIN_CLEAN)));
    assert_eq!(c.get("min_defect"), Some(&Value::Int(graduation::MIN_DEFECT)));
    assert_eq!(s(c, "rule_date"), graduation::RULE_DATE);
    assert_eq!(c.get("schema_version"), Some(&Value::Int(graduation::SCHEMA_VERSION)));
    assert_eq!(strings(c.get("labels").unwrap()), graduation::LABELS);
    assert_eq!(strings(c.get("label_sources").unwrap()), graduation::LABEL_SOURCES);
    assert_eq!(strings(c.get("kinds").unwrap()), graduation::KINDS);
    assert_eq!(strings(c.get("results").unwrap()), graduation::RESULTS);
    assert_eq!(c.get("settle"), Some(&Value::Float(checks::SETTLE)));
    let Some(Value::Dict(gf)) = d.get("grandfathered") else { panic!() };
    let mine: Vec<(String, String)> = graduation::GRANDFATHERED.iter().map(|(n, dt)| ((*n).to_string(), (*dt).to_string())).collect();
    let mut theirs: Vec<(String, String)> = gf.iter().map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string())).collect();
    let mut mine_sorted = mine.clone();
    mine_sorted.sort();
    theirs.sort();
    assert_eq!(mine_sorted, theirs);
    assert_eq!(graduation::GATED_ARMS.to_vec(), strings(d.get("gated_arms").unwrap()));
    assert_eq!(s(&d, "unknown_message"), checks::unknown_message(&["nope", "nada"]));
    // the usage text is this binary's spelling (C-26), with every other word the Python's, EXCEPT the `--ledger PATH` flag, which only the Rust has (cutover: a release carries its ledger
    // inside itself, read only, so a row is written where `--ledger` names; the intended difference `graduation-record-needs-a-named-ledger` in conformance/ALLOWED-DIFFERENCES.md).
    // The two Rust-only pieces are NAMED here, each must be present exactly once (so the difference cannot silently vanish or grow), and with them removed the text is the Python's.
    const LEDGER_FLAG: &str = " [--ledger PATH]";
    const LEDGER_SENTENCE: &str = "--ledger PATH names the ledger file the row is appended\n           to (a release binary carries its ledger inside itself, read only, so a row is written\n           ONLY where --ledger names). ";
    for piece in [LEDGER_FLAG, LEDGER_SENTENCE] {
        assert_eq!(graduation::USAGE.matches(piece).count(), 1, "the Rust-only usage text {piece:?} is not there exactly once");
    }
    let python = s(&d, "usage").replace("python3 -m iris.graduation", "iris graduation");
    assert!(!python.contains("--ledger"), "the frozen Python grew a --ledger: the difference is no longer Rust-only");
    assert_eq!(graduation::USAGE.replace(LEDGER_FLAG, "").replace(LEDGER_SENTENCE, ""), python);
}

#[test]
fn normalise_url_and_public_id_answer_as_the_python_does() {
    let d = data();
    let mut mismatches: Vec<String> = Vec::new();
    for (key, f) in [("normalise_url", graduation::normalise_url as fn(&Value) -> Result<String, graduation::LedgerError>), ("public_id", graduation::public_id)] {
        for row in rows(&d, key) {
            let input = row.get("in").unwrap();
            let got = f(input);
            let ok = match (&got, row.get("ok"), row.get("err")) {
                (Ok(g), Some(Value::Str(want)), _) => g == want,
                (Err(g), _, Some(Value::Str(want))) => &g.0 == want,
                _ => false,
            };
            if !ok {
                mismatches.push(format!("{key} {input:?}: got {got:?}, python {:?} / {:?}", row.get("ok"), row.get("err")));
            }
        }
    }
    assert!(mismatches.is_empty(), "{} disagreement(s):\n{}", mismatches.len(), mismatches.join("\n"));
}

#[test]
fn local_hosts_and_content_hashes_answer_as_the_python_does() {
    let d = data();
    for row in rows(&d, "is_local_host") {
        let host = s(row, "in");
        assert_eq!(Some(&Value::Bool(graduation::is_local_host(host))), row.get("out"), "{host:?}");
    }
    for row in rows(&d, "normalise_content") {
        let text = s(row, "in");
        assert_eq!(graduation::normalise_content(text), s(row, "out"), "{text:?}");
        assert_eq!(graduation::content_sha(text), s(row, "sha"), "{text:?}");
    }
}

#[test]
fn the_planted_pages_are_seen_as_the_python_sees_them() {
    let d = data();
    let p = d.get("planted").unwrap();
    with_ctx(Path::new("/nonexistent/ledger.json"), |ctx| {
        let (ids, hashes) = graduation::planted_seen(ctx);
        assert_eq!(ids.into_iter().collect::<Vec<_>>(), strings(p.get("ids").unwrap()));
        assert_eq!(hashes.into_iter().collect::<Vec<_>>(), strings(p.get("hashes").unwrap()));
    });
    let mut on_disk: Vec<String> = iris_ritual::assets::list_dir(&iris_ritual::assets::planted_dir()).unwrap().into_iter().map(|n| n.to_string_lossy().into_owned()).collect();
    on_disk.sort();
    assert_eq!(on_disk, strings(d.get("fixtures_in_tree").unwrap()));
}

#[test]
fn every_validation_message_is_the_pythons() {
    let d = data();
    let mut mismatches: Vec<String> = Vec::new();
    with_ctx(Path::new("/nonexistent/ledger.json"), |ctx| {
        let planted = graduation::planted_seen(ctx);
        for row in rows(&d, "validate_entry") {
            let got = graduation::validate_entry(ctx, row.get("entry").unwrap(), &planted);
            let ok = match (&got, row.get("ok"), row.get("err")) {
                (Ok(()), Some(Value::Bool(true)), _) => true,
                (Err(g), _, Some(Value::Str(want))) => &g.0 == want,
                _ => false,
            };
            if !ok {
                mismatches.push(format!("{}: got {got:?}, python ok={:?} err={:?}", s(row, "name"), row.get("ok"), row.get("err")));
            }
        }
    });
    assert!(mismatches.is_empty(), "{} disagreement(s):\n{}", mismatches.len(), mismatches.join("\n"));
}

#[test]
fn status_blocks_and_the_text_are_the_pythons_over_every_ledger() {
    let d = data();
    let dir = tmp("ledgers");
    for row in rows(&d, "ledgers") {
        let path = dir.join("graduation.json");
        std::fs::write(&path, json::dumps_indent2(row.get("ledger").unwrap())).unwrap();
        with_ctx(&path, |ctx| {
            let name = s(row, "name");
            let Some(Value::List(want)) = row.get("status") else { panic!() };
            let names = checks::names();
            assert_eq!(want.len(), names.len());
            let mine: Vec<graduation::Status> = names.iter().map(|n| graduation::status(ctx, n)).collect();
            for (m, w) in mine.iter().zip(want) {
                assert_eq!(&m.to_value(), w, "{name}: {}", m.check);
            }
            let Some(Value::Dict(blocks)) = row.get("blocks") else { panic!() };
            for (n, b) in blocks {
                assert_eq!(&Value::Bool(graduation::blocks(ctx, n)), b, "{name}: blocks({n})");
            }
            let shown = graduation::cmd_status(ctx, &[]);
            assert_eq!(shown.stdout, s(row, "text"), "{name}: text");
            assert_eq!(shown.code, i32::from(mine.iter().any(|m| m.ledger_error.is_some())));
            let as_json = graduation::cmd_status(ctx, &["--json".to_string()]);
            assert_eq!(as_json.stdout, format!("{}\n", s(row, "json")), "{name}: json");
        });
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_unknown_name_is_exit_two_and_an_arm_must_be_gated() {
    with_ctx(Path::new("/nonexistent/ledger.json"), |ctx| {
        let out = graduation::cmd_status(ctx, &["nope".to_string()]);
        assert_eq!((out.code, out.stdout.as_str()), (2, ""));
        assert_eq!(out.stderr, format!("unknown check(s): nope (known: {})\n", checks::names().join(", ")));
        assert!(graduation::arm_blocks(ctx, "images").unwrap());
        assert!(graduation::arm_blocks(ctx, "newcheck").is_err(), "an arm that was never told to the gate is an error, never a verdict");
    });
}

#[test]
fn the_run_fingerprint_the_fired_rule_and_the_advisory_sentence_are_the_pythons() {
    let d = data();
    for row in rows(&d, "run_fingerprint") {
        assert_eq!(graduation::run_fingerprint(row.get("in").unwrap()), s(row, "out"));
    }
    for row in rows(&d, "fired_from") {
        let (fired, why) = graduation::fired_from(row.get("in").unwrap(), "fail:images");
        let Some(Value::List(want)) = row.get("out") else { panic!() };
        let want_fired = match &want[0] {
            Value::Bool(b) => Some(*b),
            _ => None,
        };
        assert_eq!(fired, want_fired, "{row:?}");
        assert_eq!(why.map_or(Value::Null, Value::Str), want[1], "{row:?}");
    }
    let dir = tmp("advisory");
    for row in rows(&d, "advisory_sentence") {
        let path = dir.join("l.json");
        match row.get("ledger") {
            Some(Value::Null) | None => {
                let _ = std::fs::remove_file(&path);
            }
            Some(l) => std::fs::write(&path, json::dumps_indent2(l)).unwrap(),
        }
        with_ctx(&path, |ctx| assert_eq!(graduation::advisory_sentence(ctx, "images", "fail:images", "boom"), s(row, "out")));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_recorded_row_is_what_the_python_builds() {
    let d = data();
    for row in rows(&d, "build_entry") {
        let result = {
            let mut r = row.get("result").unwrap().clone();
            r.insert("reason", Value::Str("why".to_string()));
            r
        };
        let got = graduation::build_entry("images", "url:https://example.com/a", "public", &"c".repeat(64), s(row, "label"), "human", &result, "fail:images", pinned(), "0.3.0.dev0");
        match (got, row.get("out"), row.get("err")) {
            (Ok(g), Some(want), _) => assert_eq!(&g, want, "{row:?}"),
            (Err(g), _, Some(Value::Str(want))) => assert_eq!(&g.0, want),
            (g, o, e) => panic!("{g:?} vs {o:?} / {e:?}"),
        }
    }
    assert_eq!(graduation::utc_stamp(pinned()), "2026-11-23T12:00:00Z");
}

fn copy_planted_without(skip: &str, to: &Path) {
    let dir = iris_ritual::assets::planted_dir();
    for name in iris_ritual::assets::list_dir(&dir).unwrap() {
        if name.to_string_lossy() != skip {
            std::fs::write(to.join(&name), iris_ritual::assets::read(&dir.join(&name)).unwrap()).unwrap();
        }
    }
}

#[test]
fn removing_a_planted_file_demotes_that_checks_fail_to_unverified_unproven_check() {
    let d = data();
    let dir = tmp("gate");
    for row in rows(&d, "gate") {
        let (name, removed) = (s(row, "check"), s(row, "removed"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        copy_planted_without(removed, &dir);
        let spec = checks::get(name).unwrap();
        assert_eq!(checks::missing_fixtures(spec, &dir).iter().map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect::<Vec<_>>(), strings(row.get("missing").unwrap()));
        let mk = |pairs: Vec<(&str, Value)>| Value::dict(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect());
        let st = |x: &str| Value::Str(x.to_string());
        let mut armed = mk(vec![("verdict", st(spec.fail_verdict)), ("reason", st("r")), ("arm", st(spec.fail_verdict))]);
        checks::gate(&mut armed, &dir);
        assert_eq!(&armed, row.get("armed").unwrap(), "{name} minus {removed}");
        assert_eq!(armed.get("verdict"), Some(&st("unverified")));
        assert_eq!(armed.get("arm"), Some(&st("unverified:unproven-check")), "the arm follows the verdict");
        let mut bare = mk(vec![("verdict", st(spec.fail_verdict)), ("reason", st("r"))]);
        checks::gate(&mut bare, &dir);
        assert_eq!(&bare, row.get("bare").unwrap());
        assert!(bare.get("arm").is_none(), "a result that was never stamped is not stamped by the gate");
        let mut adv = mk(vec![
            ("verdict", st("pass")),
            ("reason", st("rendered")),
            ("advisories", Value::List(vec![mk(vec![("check", st(name)), ("verdict", st(spec.fail_verdict)), ("reason", st("x"))])])),
        ]);
        checks::gate(&mut adv, &dir);
        assert_eq!(&adv, row.get("advisory").unwrap(), "{name} minus {removed}: an advisory is marked, never dropped");
        let mut other = mk(vec![("verdict", st("fail:blank")), ("reason", st("b"))]);
        checks::gate(&mut other, &dir);
        assert_eq!(&other, row.get("other").unwrap(), "no other verdict is ever rewritten");
        assert!(checks::assert_fixtures(&dir).is_err());
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(checks::assert_fixtures(&iris_ritual::assets::planted_dir()).is_ok(), "the shipped fixtures all exist");
}

#[test]
fn the_proof_is_judged_as_the_python_judges_it() {
    let d = data();
    for row in rows(&d, "judge_proof") {
        let spec = checks::get(s(row, "check")).unwrap();
        let Some(Value::List(fails)) = row.get("fails") else { panic!() };
        let fails: Vec<Option<String>> = fails.iter().map(|v| v.as_str().map(str::to_string)).collect();
        let pass = row.get("pass").and_then(Value::as_str);
        let (state, reason) = checks::judge_proof(spec, &fails, pass);
        assert_eq!(state.word(), s(row, "state"), "{row:?}");
        assert_eq!(reason, s(row, "reason"), "{row:?}");
    }
    // the pure rule, said directly
    let images = checks::get("images").unwrap();
    assert_eq!(checks::judge_proof(images, &[Some("fail:images".into())], Some("pass")).0, Proof::Proven);
    assert_eq!(checks::judge_proof(images, &[Some("pass".into())], Some("pass")).0, Proof::NotProven, "a check that misses its own defect");
    assert_eq!(checks::judge_proof(images, &[Some("fail:images".into())], Some("fail:images")).0, Proof::NotProven, "a check that fires on everything");
    assert_eq!(checks::judge_proof(images, &[Some("unverified".into())], Some("pass")).0, Proof::Blind, "could not look is blind, never proven");
    let unl = checks::get("unlabeled").unwrap();
    assert_eq!(checks::judge_proof(unl, &[Some("fail:unlabeled".into()), Some("pass".into())], Some("pass")).0, Proof::NotProven, "every must-fail page has to fire");
}

#[test]
fn the_exit_code_is_one_for_not_proven_two_for_blind_and_zero_for_proven() {
    let row = |state: &str| Value::Dict(vec![("state".to_string(), Value::Str(state.to_string()))]);
    assert_eq!(checks::exit_code(&[row("proven"), row("proven")]), 0);
    assert_eq!(checks::exit_code(&[row("proven"), row("blind")]), 2);
    assert_eq!(checks::exit_code(&[row("blind"), row("not-proven")]), 1, "not-proven outranks blind");
    assert_eq!(checks::exit_code(&[]), 0);
}
