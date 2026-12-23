//! P8-44 stage 7, the Done-when of the row that a browser can answer (the third, `--rehearse` and every exit code, is `crates/iris/tests/rehearse_exit_codes.rs`):
//!
//! * **no profile directory is left after 50 takes.** Fifty takes in one private temporary directory, rehearsals and takes with a camera mixed, ten of them over a browser killed from outside in the
//!   middle of the take (the pid is the one the test's own handle recorded at spawn, never a name). The directory is read after EVERY take, so a leak names its take, and a stranger's directory cannot
//!   count because the temporary directory is this test's own;
//! * **the ledger of a recorded run equals a no-recording control.** The same screenplay, a click, a wait, a typed value, a key, a navigation and two checks, run once with the camera off (`film = false`,
//!   a rehearsal) and once with it on (a take), on a page that changes under the take's own hand: the steps are compared WHOLE, key for key, and the only keys the comparison drops are the rehearsal's own
//!   additions and the clock readings, each named below. `film_take_real.rs` holds the same claim for a click and a check; this is the several-verb version.
//!
//! **Without a browser these tests FAIL and never skip** (`common::chrome`).

mod common;

use std::path::Path;
use std::time::{Duration, Instant};

use common::*;
use iris_browser::discover::Mode;
use iris_browser::pin::Target;
use iris_ritual::film_take::{self, HostFacts};
use iris_ritual::oneshot::{open_for_record, World};
use iris_ritual::recorder::{self, Ask, Plan};
use iris_ritual::take::{self, Ended};
use iris_script::flow::FlowRoots;
use iris_state::dirs::Platform;
use iris_state::outpath::Door;
use iris_verdict::Value;

fn world(p: &Private) -> World<'_> {
    World { env: &p.env, chrome_override: Some(chrome().into_os_string()), platform: Platform::Linux, target: Target::current(), discovery: Mode::PythonParity, scheme_env: None }
}

fn plan_of(p: &Private, screenplay: &str, url: &str, rehearse: bool, out: Option<&Path>) -> Plan {
    let file = p.root.join("sp.json");
    std::fs::write(&file, screenplay).unwrap();
    let ask = Ask {
        path: file.to_string_lossy().into_owned(),
        url: Some(url.to_string()),
        out: out.map(|o| o.to_string_lossy().into_owned()),
        rehearse,
        direct: true,
        outside_root: !rehearse,
        allow_schemes: vec![],
        ..Ask::default()
    };
    let roots = FlowRoots { config: p.root.join("home/.config/iris").to_string_lossy().into_owned(), checkout: None };
    let door = Door::new(&p.env);
    match recorder::plan(&ask, &roots, &door) {
        Ok(plan) => plan,
        Err(e) => panic!("the screenplay does not plan: {e:?}"),
    }
}

/// How one take of the fifty ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// A rehearsal that runs to its end.
    Rehearsal,
    /// A take with a camera that runs to its end and writes its film.
    Camera,
    /// A rehearsal whose browser is killed from outside while it holds a pause.
    RehearsalKilled,
    /// A take with a camera whose browser is killed from outside while it holds a pause.
    CameraKilled,
}

const SHORT: &str = r#"{"format": 2, "header": {"record": {"width": 320, "height": 200}}, "steps": [{"kind": "pause", "seconds": 0.2}]}"#;
const LONG: &str = r#"{"format": 2, "header": {"record": {"width": 320, "height": 200}}, "steps": [{"kind": "pause", "seconds": 3}, {"kind": "pause", "seconds": 0}]}"#;

/// One take of `kind`, the way `record_cli` runs it: open a browser (its profile directory is a child of the private temporary directory), take, close. Returns what the take answered (`None` when
/// the browser's death left the take no answer) and the profile directory the browser had.
fn one(p: &Private, kind: Kind, n: usize) -> (Option<Value>, std::path::PathBuf) {
    let killed = matches!(kind, Kind::RehearsalKilled | Kind::CameraKilled);
    let rehearse = matches!(kind, Kind::Rehearsal | Kind::RehearsalKilled);
    let out = p.root.join(format!("take-{n}.mp4"));
    let plan = plan_of(p, if killed { LONG } else { SHORT }, "about:blank", rehearse, (!rehearse).then_some(out.as_path()));
    let w = world(p);
    let rec = open_for_record(&w, &chrome(), (plan.width, plan.height), vec![]).unwrap_or_else(|e| panic!("take {n}: open: {e:?}"));
    let dir = rec.profile_dir();
    // THE IDENTITY THIS TEST'S OWN HANDLE RECORDED AT SPAWN (the pid and the start time the supervisor read): the killer reads it from `rec`, never from a listing or a name, and ends the browser through
    // iris-proc's identity-checked door, which signals only a process that still has that start time and still runs the binary
    let pid = rec.browser().pid();
    let started = rec.browser().starttime().expect("the start time recorded at spawn");
    let exe = chrome();
    let killer = killed.then(|| {
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(700));
            iris_proc::tree::kill_if_exe(&[(pid, started)], &exe.to_string_lossy())
        })
    });
    let door = Door::new(&p.env);
    let mut act = iris_ritual::act::real::ActState::default();
    let res = {
        let mut d = iris_ritual::act::real::RealDrive::new(rec.browser(), rec.page(), &mut act);
        let began = iris_ritual::act::Drive::monotonic(&mut d);
        if rehearse {
            match take::rehearse(&mut d, &plan, began + plan.deadline_seconds) {
                Ok(Ended::Result(r)) => Some(r),
                Err(_) if killed => None,
                Err(e) => panic!("take {n}: the rehearsal raised: {e:?}"),
            }
        } else {
            match film_take::film_with(rec.browser(), rec.page(), &mut d, &door, &plan, began, &HostFacts::default(), true) {
                Ok(r) => Some(r),
                Err(_) if killed => None,
                Err(e) => panic!("take {n}: the take raised: {e:?}"),
            }
        }
    };
    if let Some(k) = killer {
        assert_eq!(k.join().unwrap(), 1, "take {n} ({kind:?}): the browser the handle recorded was not signalled");
    }
    // the answer's own word for the close is read, never dropped: a browser that died is closed all the same
    let closed = rec.close();
    assert_eq!(closed, "closed", "take {n} ({kind:?}): the browser was not closed cleanly");
    if kind == Kind::Camera {
        let res = res.as_ref().expect("a clean take answers");
        assert_eq!(str_of(res, "state"), "recorded", "take {n}: {res:?}");
        assert!(out.exists(), "take {n}: a recorded take wrote no film");
    }
    if let Some(res) = &res {
        if killed {
            assert!(!matches!(res.get("state").and_then(Value::as_str), Some("recorded")), "take {n}: a browser killed mid-take was called recorded: {res:?}");
        }
    }
    // the film and its sidecar are not what this test counts, and the box's temporary space stays small
    let _ = std::fs::remove_file(&out);
    let _ = std::fs::remove_file(format!("{}.json", out.display()));
    (res, dir)
}

/// Done-when 4. Fifty takes, in this order: four of every five run to their end (rehearsal, camera, rehearsal, camera) and the fifth is killed (a rehearsal on the odd fives, a take with a camera on the
/// even ones), so 20 rehearsals, 20 takes with a camera and 10 deaths, 5 of each kind. After every one the private temporary directory holds no `iris-*` directory; before the first it holds none.
///
/// The fifty are spread over five tests of ten consecutive takes (nextest runs each test as its own process, and every take is real browser time): test `s` makes takes `10 * s` to `10 * s + 9`, whose
/// kinds are the ones the single test gave them (the kind depends on `n` alone), so each holds 4 rehearsals, 4 takes with a camera and 2 deaths, one of each kind, and the five hold the 20, 20, 5 and 5.
/// Each makes its own private world and asserts after every take, as the single test did.
const FIFTY: usize = 50;
const TAKES_PER_TEST: usize = 10;

fn fifty_takes_part(part: usize) {
    let _g = serial();
    let p = Private::new(&format!("done-when-fifty-{part}"));
    let before = p.profile_dirs();
    assert!(before.is_empty(), "the private temporary directory starts with a directory in it: {before:?}");
    let began = Instant::now();
    let mut counts = [0usize; 4];
    for n in part * TAKES_PER_TEST..(part + 1) * TAKES_PER_TEST {
        let kind = match n % 5 {
            0 | 2 => Kind::Rehearsal,
            1 | 3 => Kind::Camera,
            _ if (n / 5) % 2 == 0 => Kind::RehearsalKilled,
            _ => Kind::CameraKilled,
        };
        counts[match kind {
            Kind::Rehearsal => 0,
            Kind::Camera => 1,
            Kind::RehearsalKilled => 2,
            Kind::CameraKilled => 3,
        }] += 1;
        let (_res, dir) = one(&p, kind, n);
        assert!(!dir.exists(), "take {n} ({kind:?}) left its profile directory {}", dir.display());
        let left = p.profile_dirs();
        assert!(left.is_empty(), "take {n} ({kind:?}) left {left:?}");
    }
    assert_eq!(counts, [4, 4, 1, 1], "the mix of this part's ten (five of them make the fifty's [20, 20, 5, 5])");
    assert_eq!(p.profile_dirs(), before, "after its ten takes the directory is as it was before them");
    let wall = began.elapsed();
    eprintln!("takes {} to {}: {:.1}s wall", part * TAKES_PER_TEST, (part + 1) * TAKES_PER_TEST - 1, wall.as_secs_f64());
    // The fifty's 600 s cap, scaled to this part's share of it (120 s for ten takes: a 5x slowdown per take still fails).
    let cap = Duration::from_secs(600 * TAKES_PER_TEST as u64 / FIFTY as u64);
    assert!(wall < cap, "ten takes took {wall:?}, cap {cap:?}");
}

#[test]
fn no_profile_directory_is_left_after_takes_0_to_9_of_fifty_rehearsals_and_cameras_mixed_and_a_browser_that_dies() {
    assert_eq!(FIFTY, 5 * TAKES_PER_TEST, "five parts of ten make the fifty");
    fifty_takes_part(0);
}

#[test]
fn no_profile_directory_is_left_after_takes_10_to_19_of_fifty_rehearsals_and_cameras_mixed_and_a_browser_that_dies() {
    fifty_takes_part(1);
}

#[test]
fn no_profile_directory_is_left_after_takes_20_to_29_of_fifty_rehearsals_and_cameras_mixed_and_a_browser_that_dies() {
    fifty_takes_part(2);
}

#[test]
fn no_profile_directory_is_left_after_takes_30_to_39_of_fifty_rehearsals_and_cameras_mixed_and_a_browser_that_dies() {
    fifty_takes_part(3);
}

#[test]
fn no_profile_directory_is_left_after_takes_40_to_49_of_fifty_rehearsals_and_cameras_mixed_and_a_browser_that_dies() {
    fifty_takes_part(4);
}

// ---- the ledger of a recorded run equals a no-recording control ------------------------------------------------------------------------------------------------------------------------------------

/// A page that changes under the take: a button that sets a line and adds a second button; a field whose Enter key sets another; and a link-less second page the screenplay navigates to.
const PAGE: &str = "<!doctype html><title>Ledger</title><style>body{margin:0;font:16px system-ui}input,button{font-size:18px;padding:10px;margin:8px}</style>\
<input id=q aria-label=\"Query\"><button id=go>Go</button><div id=out>ready</div><div id=key>no key</div>\
<script>document.getElementById('go').onclick=function(){document.getElementById('out').textContent='went';var b=document.createElement('button');b.textContent='Later';document.body.appendChild(b)};\
document.getElementById('q').onkeydown=function(e){if(e.key==='Enter'){document.getElementById('key').textContent='entered:'+this.value}};</script>";
const NEXT: &str = "<!doctype html><title>Next</title><h1 id=h>arrived</h1><button>Back</button>";

fn ledger_play() -> &'static str {
    r#"{"format": 3, "header": {"record": {"width": 640, "height": 400}}, "steps": [
        {"kind": "act", "verb": "click", "locator": {"role": "button", "name": "Go"}},
        {"kind": "wait", "locator": {"role": "button", "name": "Later"}, "until": "visible", "timeout": 5},
        {"kind": "act", "verb": "type", "locator": {"role": "textbox", "name": "Query"}, "value": "hello"},
        {"kind": "act", "verb": "press", "locator": {"role": "textbox", "name": "Query"}, "value": "Enter"},
        {"kind": "check", "check": "text", "expected": "entered:hello"},
        {"kind": "navigate", "url": "/next"},
        {"kind": "check", "check": "text", "expected": "arrived"}]}"#
}

/// What a step row holds that the comparison does not read, and nothing else (measured: the rows of the two sides hold these keys and no others beyond the ledger).
///
/// * `resolution`: the rehearsal's own addition (what a person reads a rehearsal's step state as: `resolved`, `missing`, `ambiguous`), which a take does not write;
/// * `elapsed`: the seconds a wait or a navigate took, this run's clock. The seconds inside a `reason` are masked the same way ([`mask_seconds`]); the poll count beside it is compared (the wait
///   is for a node the click makes at once, so it is met on the first poll in both).
const NOT_LEDGER: [&str; 2] = ["resolution", "elapsed"];

fn steps_of(res: &Value) -> Vec<Value> {
    match res.get("steps") {
        Some(Value::List(rows)) => rows.clone(),
        other => panic!("no steps in {other:?}"),
    }
}

/// A reason with the seconds of a step masked, as the D-4 entries `navigate-seconds`, `wait-seconds-in-steps` and `held-seconds-in-step-reason` do for the conformance suite: the number right after
/// `after `, `held for ` or ` in ` and before its `s` is this run's clock (`is visible after 0.158s (3 polls)`, `navigated to http://h/p in 0.011s`). The template around it is compared.
fn mask_seconds(reason: &str) -> String {
    let mut out = String::new();
    let mut rest = reason;
    'scan: while !rest.is_empty() {
        for lead in ["after ", "held for ", " in "] {
            if let Some(tail) = rest.strip_prefix(lead) {
                let digits: usize = tail.chars().take_while(|c| c.is_ascii_digit() || *c == '.').count();
                if digits > 0 && tail[digits..].starts_with('s') {
                    out.push_str(lead);
                    out.push_str("<seconds>");
                    rest = &tail[digits..];
                    continue 'scan;
                }
            }
        }
        let c = rest.chars().next().unwrap();
        out.push(c);
        rest = &rest[c.len_utf8()..];
    }
    out
}

/// A row with the keys that are not the ledger removed (and the seconds of its reason masked), as `(key, value)` pairs in the order the row holds them.
fn ledger_of(row: &Value) -> Vec<(String, Value)> {
    match row {
        Value::Dict(pairs) => pairs
            .iter()
            .filter(|(k, _)| !NOT_LEDGER.contains(&k.as_str()))
            .map(|(k, v)| match (k.as_str(), v) {
                ("reason", Value::Str(text)) => (k.clone(), Value::Str(mask_seconds(text))),
                _ => (k.clone(), v.clone()),
            })
            .collect(),
        other => panic!("a step row is not a dict: {other:?}"),
    }
}

#[test]
fn the_seconds_mask_touches_only_the_number_after_its_three_leads() {
    assert_eq!(mask_seconds("is visible after 0.158s (3 polls): x"), "is visible after <seconds>s (3 polls): x");
    assert_eq!(mask_seconds("held for 0.5s"), "held for <seconds>s");
    assert_eq!(mask_seconds("navigated to http://h/p in 0.011s"), "navigated to http://h/p in <seconds>s");
    // a count, a version and a word that is not a number stay
    assert_eq!(mask_seconds("after 3 tries, held for good, in 2 polls, 10 steps"), "after 3 tries, held for good, in 2 polls, 10 steps");
}

/// Done-when 2: the steps of a take with a camera are the steps of the same screenplay with the camera off, key for key, over a click, a wait, a type, a press, two checks and a navigation.
#[test]
fn the_ledger_of_a_recorded_run_equals_a_no_recording_control_over_several_verbs() {
    let _g = serial();
    let site = Fixture::start(|seen, _| if seen.path.starts_with("/next") { Reply::html(NEXT) } else { Reply::html(PAGE) });
    let p = Private::new("done-when-ledger");
    // the control first (film = false: the rehearsal is `_film_take` with the camera off), then the take (film = true), each in its own browser
    let control_plan = plan_of(&p, ledger_play(), &site.url("/"), true, None);
    let w = world(&p);
    let rec = open_for_record(&w, &chrome(), (control_plan.width, control_plan.height), vec![]).unwrap_or_else(|e| panic!("open: {e:?}"));
    let mut act = iris_ritual::act::real::ActState::default();
    let control = {
        let mut d = iris_ritual::act::real::RealDrive::new(rec.browser(), rec.page(), &mut act);
        let began = iris_ritual::act::Drive::monotonic(&mut d);
        match take::rehearse(&mut d, &control_plan, began + control_plan.deadline_seconds) {
            Ok(Ended::Result(r)) => r,
            Err(e) => panic!("the control raised: {e:?}"),
        }
    };
    assert_eq!(rec.close(), "closed");
    let out = p.root.join("ledger.mp4");
    let take_plan = plan_of(&p, ledger_play(), &site.url("/"), false, Some(&out));
    let rec = open_for_record(&w, &chrome(), (take_plan.width, take_plan.height), vec![]).unwrap_or_else(|e| panic!("open: {e:?}"));
    let mut act = iris_ritual::act::real::ActState::default();
    let door = Door::new(&p.env);
    let filmed = {
        let mut d = iris_ritual::act::real::RealDrive::new(rec.browser(), rec.page(), &mut act);
        let began = iris_ritual::act::Drive::monotonic(&mut d);
        match film_take::film_with(rec.browser(), rec.page(), &mut d, &door, &take_plan, began, &HostFacts::default(), true) {
            Ok(r) => r,
            Err(e) => panic!("the take raised: {e:?}"),
        }
    };
    assert_eq!(rec.close(), "closed");
    // the control resolved every step (so the comparison is of a ledger that says something) and the take was filmed
    assert_eq!(str_of(&control, "state"), "rehearsed", "{control:?}");
    assert_eq!(str_of(&control, "verdict"), "acted", "{control:?}");
    assert!(take::resolved(&control), "the control did not resolve every step: {control:?}");
    assert_eq!(str_of(&filmed, "state"), "recorded", "{filmed:?}");
    assert_eq!(str_of(&filmed, "verdict"), str_of(&control, "verdict"), "the verdict moved");
    let (a, b) = (steps_of(&control), steps_of(&filmed));
    assert_eq!(a.len(), 7, "the control's rows: {a:?}");
    assert_eq!(b.len(), a.len(), "the take's rows: {b:?}");
    let verbs: Vec<String> = a.iter().map(|r| format!("{}:{}", str_of(r, "kind"), r.get("verb").and_then(Value::as_str).unwrap_or(""))).collect();
    assert_eq!(verbs, ["act:click", "wait:", "act:type", "act:press", "check:", "navigate:", "check:"], "the screenplay is the one the test means to compare");
    for (n, (control_row, take_row)) in a.iter().zip(&b).enumerate() {
        assert_eq!(ledger_of(take_row), ledger_of(control_row), "step {}: the camera moved the ledger\n control {control_row:?}\n take    {take_row:?}", n + 1);
    }
    // the camera adds nothing to a row: the keys of a take's row are the control's, less the rehearsal's own `resolution`
    for (control_row, take_row) in a.iter().zip(&b) {
        let keys = |r: &Value, drop: &[&str]| match r {
            Value::Dict(p) => p.iter().map(|(k, _)| k.clone()).filter(|k| !drop.contains(&k.as_str())).collect::<Vec<_>>(),
            other => panic!("{other:?}"),
        };
        assert_eq!(keys(take_row, &[]), keys(control_row, &["resolution"]), "a row's keys");
    }
    let _ = std::fs::remove_file(&out);
    let _ = std::fs::remove_file(format!("{}.json", out.display()));
    assert!(p.profile_dirs().is_empty(), "{:?}", p.profile_dirs());
}
