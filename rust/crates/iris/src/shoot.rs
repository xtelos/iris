//! `iris shoot` (P8-27, P8-28, P8-29): the arguments the verb reads, handed to the one-shot driver (`iris-ritual`), and the answer written
//! the way `cli._emit` writes it.
//!
//! The SHIPPED table makes `shoot` native for [`NATIVE_FLAGS`] since P8-30, the row at which a plain `pass` can be equal to the frozen Python's: a
//! page is judged whole, its frames, closed shadow roots, dialogs, canvases, hover-gated rules and (`--bounce`) remount included, and the result is
//! the whole one (exit 0 only for `pass`, as `cli._finish`). P8-31 adds `--film` (with `--film-seconds`), `--recurrence` and `--repeat`. A `shoot` that
//! names a flag outside the set goes WHOLE to the frozen Python
//! (C-6), stamped `python`; it is never half answered here. P8-32 adds `--stay` (the opt-in `unverified:moved` arm). An `https` target is native since P8-32 (the TLS preflight, `iris_ritual::tls`), and
//! decision C-34's scheme route (an https target to the Python) is gone. A valid `--ready-*` condition is waited for natively (`unverified:not-ready`).
//! `--out` and `--outside-root` are native with the out-path door (`iris_state::outpath`): the judged capture is written through it BEFORE the
//! result is emitted and the result names `out`, `outside_root` and `out_error` ([`finish`], `cli._finish`).

use iris_browser::discover::{self, Mode};
use iris_browser::pin::Target;
use iris_ritual::oneshot::{self, Hooks, Outcome, Request, World};
use iris_session::policy;
use iris_state::dirs::{Platform, ProcessEnv};
use iris_state::outpath::Door;
use iris_verdict::Value;

use crate::argparse::Parsed;
use crate::route::Answer;

/// The flags this handler honours end to end. A `shoot` that names any other flag goes whole to the Python (C-6). `--keyboard` (the Tab walk, `iris_ritual::keyboard`) joined at
/// P8-36. `--device` and `--widths` joined at P8-33 (the device's three commands read back before the first navigation, and one cold run per width).
/// `--settle` joined at P8-28, `--ready-*` (a valid condition is waited for and `unverified:not-ready` is native) and `--out` / `--outside-root`
/// (with the out-path door) and `--bounce` at P8-30, `--film`, `--film-seconds`, `--recurrence` and `--repeat` at P8-31, and `--stay` at P8-32.
pub const NATIVE_FLAGS: &[&str] = &[
    "--json", "--window", "--dpr", "--allow-scheme", "--allow-all-hosts", "--allow-host", "--allow-internal-hosts", "--settle", "--ready-role", "--ready-name", "--ready-nth", "--ready-text",
    "--ready-timeout", "--contrast", "--a11y", "--out", "--outside-root", "--bounce", "--film", "--film-seconds", "--recurrence", "--repeat", "--stay", "--device", "--widths", "--keyboard",
];

/// `cli._finish` for the one capture a `shoot` writes: the judged PNG goes through the out-path door BEFORE the result is emitted, and the result
/// names where it went (`out`, `outside_root` only when the write really left the artifact root, a `note` the door has to say) or why it did not
/// (`out: null`, `out_error`, and the reason says so). The verdict is never changed: a file iris could not write is not evidence about the app.
///
/// Nothing is written without a capture (`out_path and png_holder`): an answer that came before a page was judged has no bytes, and a placeholder
/// would be iris fabricating evidence. An empty `--out ""` is no request at all, as the Python's truthiness makes it.
#[must_use]
pub fn finish(mut result: Value, out_path: Option<&str>, outside_root: bool, png: Option<&[u8]>, door: &Door<'_>) -> Value {
    let (Some(path), Some(png)) = (out_path.filter(|p| !p.is_empty()), png) else { return result };
    match door.write_out(path, png, outside_root, &[]) {
        None => {
            // THE RESOLVED PATH, and the escape named: a relative `--out` lands inside the artifact root, so the path the caller typed is not where
            // the file is.
            let named = door.named_out(path, outside_root, false, &[]);
            let own_note = result.get("note").and_then(Value::as_str).filter(|n| !n.is_empty()).map(str::to_string);
            iris_ritual::result::set(&mut result, "out", Value::Str(named.out));
            if named.outside_root {
                iris_ritual::result::set(&mut result, "outside_root", Value::Bool(true));
            }
            if let Some(note) = named.note.filter(|n| !n.is_empty()) {
                // A repair note (the root was made private) joins the result's own `note`.
                let said = own_note.map_or(note.clone(), |own| format!("{own}; {note}"));
                iris_ritual::result::set(&mut result, "note", Value::Str(said));
            }
        }
        Some(error) => {
            // THE VERDICT IS EMITTED UNCHANGED, and `out_error` says why in the reason too, because that is the pair every reader sees first.
            let reason = result.get("reason").and_then(Value::as_str).unwrap_or("").to_string();
            iris_ritual::result::set(&mut result, "out", Value::Null);
            iris_ritual::result::set(&mut result, "out_error", Value::Str(error.clone()));
            iris_ritual::result::set(&mut result, "reason", Value::Str(format!("{reason}; iris judged the page and the capture was not written: {error}")));
        }
    }
    result
}

/// `cli._finish` for the contact sheet of a `--film`: written through the same out-path door as the capture, AFTER it and AFTER the winning run of a
/// `--repeat` is known (the sheet is the winner's bytes, never the last run's), and the film's own result names where it went. The verdict is untouched
/// either way: failing to write a contact sheet is not evidence about the app.
///
/// A film that produced no sheet (`refused:no-frames`, `refused:budget`, `unverified:motion`) has no bytes to write and no path to name.
#[must_use]
pub fn finish_film(mut result: Value, film_path: Option<&str>, outside_root: bool, sheet: Option<&[u8]>, door: &Door<'_>) -> Value {
    let (Some(path), Some(sheet)) = (film_path.filter(|p| !p.is_empty()), sheet) else { return result };
    let Some(Value::Dict(mut film)) = result.get("film").cloned() else { return result };
    let film_set = |film: &mut Vec<(String, Value)>, key: &str, value: Value| match film.iter_mut().find(|(k, _)| k == key) {
        Some(slot) => slot.1 = value,
        None => film.push((key.to_string(), value)),
    };
    let reason = film.iter().find(|(k, _)| k == "reason").and_then(|(_, v)| v.as_str()).unwrap_or("").to_string();
    match door.write_out(path, sheet, outside_root, &[]) {
        Some(error) => {
            // SAID OUT LOUD, on the film's own key: a `path` a reader cannot open is worse than no film
            film_set(&mut film, "state", Value::Str("unverified:filmstrip".to_string()));
            film_set(&mut film, "path", Value::Null);
            film_set(&mut film, "reason", Value::Str(format!("iris filmed and the contact sheet was not written: {error}")));
            iris_ritual::result::set(&mut result, "film", Value::Dict(film));
            iris_verdict::arms::stamp(&mut result);
        }
        None => {
            // THE PATH REACHES THE SENTENCE PEOPLE QUOTE, not only a field
            let named = door.named_out(path, outside_root, false, &[]);
            film_set(&mut film, "path", Value::Str(named.out.clone()));
            if named.outside_root {
                film_set(&mut film, "outside_root", Value::Bool(true));
            }
            film_set(&mut film, "reason", Value::Str(format!("{reason}; contact sheet at {}", named.out)));
            iris_ritual::result::set(&mut result, "film", Value::Dict(film));
        }
    }
    result
}

/// The request a parse of `iris shoot ...` makes.
#[must_use]
pub fn request_of(parsed: &Parsed) -> Option<Request> {
    let url = parsed.value("url")?.to_string();
    let flag = |f: &str| parsed.flags.contains(&f);
    Some(Request {
        url,
        no_target: false,
        allow_schemes: parsed.all("--allow-scheme"),
        allow_hosts: flag("--allow-host").then(|| parsed.all("--allow-host")),
        allow_internal_hosts: flag("--allow-internal-hosts"),
        allow_all_hosts: flag("--allow-all-hosts"),
        window: parsed.value("--window").map(str::to_string),
        dpr: parsed.value("--dpr").and_then(crate::types::py_int).map_or(1, |n| u32::try_from(n).unwrap_or(1)),
        dpr_raw: Some(parsed.value("--dpr").and_then(crate::types::py_int).unwrap_or(1)),
        device: parsed.value("--device").map(str::to_string),
        widths: parsed.value("--widths").map(str::to_string),
        // `type=float`: argparse already refused what `float()` refuses, so a value that is here reads
        settle: parsed.value("--settle").and_then(iris_verdict::pystr::float_from_str),
        ready: iris_ritual::ready::Flags {
            role: parsed.value("--ready-role").map(str::to_string),
            name: parsed.value("--ready-name").map(str::to_string),
            nth: parsed.value("--ready-nth").and_then(crate::types::py_int_text),
            text: parsed.value("--ready-text").map(str::to_string),
            timeout: parsed.value("--ready-timeout").and_then(iris_verdict::pystr::float_from_str),
        },
        bounce: flag("--bounce"),
        // `film_seconds=args.film_seconds if args.film else None`: an empty `--film ""` is no film (truthiness), and the seconds default to 3.0
        film_seconds: parsed.value("--film").filter(|p| !p.is_empty()).map(|_| parsed.value("--film-seconds").and_then(iris_verdict::pystr::float_from_str).unwrap_or(iris_ritual::filmstrip::DEFAULT_SECONDS)),
        recurrence: flag("--recurrence"),
        keyboard: flag("--keyboard"),
        // P8-32: `stay=bool(getattr(args, "stay", False))`; a shoot has no profile, so nothing is declared beyond the flag
        stay: flag("--stay"),
        named_profile: None,
        optional_requests: Vec::new(),
        wide_by_design: false,
        // P8-30: every page is judged whole by the shoot verify (frames, closed roots, dialogs, canvas, hover and the bounce included)
        judge: Some(crate::side_cli::judge_for(flag("--contrast"), flag("--a11y"))),
        // a shoot has no profile, so no sign-in; `--after` is a verify's flag
        login: None,
        after: None,
        flow_roots: None,
    })
}

/// One cold run of `iris shoot` and the bytes it kept: `cli._run_browser`'s result, the capture iris judged (`--out`) and the contact sheet (`--film`).
pub(crate) struct Run {
    pub(crate) result: Value,
    pub(crate) png: Option<Vec<u8>>,
    pub(crate) sheet: Option<Vec<u8>>,
}

/// `cli._repeat`: run a capture N times and report the WORST verdict with the distribution. `once()` is one cold run.
///
/// Returns the run that WON with ITS OWN bytes, which is the whole reason a run carries them: the first version kept the captures in a holder the caller
/// refilled every run, so `--out` wrote the LAST run's picture beside the WORST run's verdict, and `--film` would have reintroduced the bug one flag
/// along. EVERY RUN IS A COLD START (a new browser and a new profile directory), so a repeat sees first-load flakes and is blind to a second visit, and
/// the result says so. THE WORST WINS: the modal verdict of 7 passes and 3 unverifieds would be a pass 70% of the time about a route iris could not
/// vouch for 30% of the time. There is no ledger across calls (I-8): this is the within-run question and nothing is stored.
fn repeat(repeat_flag: Option<f64>, once: &mut dyn FnMut() -> Run) -> Run {
    let (n, note) = iris_ritual::stability::sane_runs(repeat_flag);
    let mut runs: Vec<Run> = (0..n).map(|_| once()).collect();
    if repeat_flag.is_none() && note.is_none() {
        return runs.remove(0);
    }
    let verdicts: Vec<String> = runs.iter().map(|r| r.result.get("verdict").and_then(Value::as_str).unwrap_or("unverified").to_string()).collect();
    let summary = iris_ritual::stability::summarise(&verdicts, note.as_deref());
    // THE WORST RUN'S OWN RESULT AND ITS OWN CAPTURE, so every field describes the run the verdict came from rather than an average of runs that disagree.
    // Among equally bad runs one that carries an advisory wins, so an advisory is never dropped behind a clean run that came first.
    let advisory = |r: &Run| usize::from(!matches!(r.result.get("advisories"), Some(Value::List(a)) if !a.is_empty()));
    let at = (0..runs.len())
        .min_by_key(|i| (iris_ritual::stability::verdict_severity(&verdicts[*i]), advisory(&runs[*i])))
        .unwrap_or(0);
    let mut won = runs.swap_remove(at);
    let said = won.result.get("reason").and_then(Value::as_str).unwrap_or("").to_string();
    iris_ritual::result::set(&mut won.result, "reason", Value::Str(format!("{said} [{}]", iris_ritual::stability::reason(&summary))));
    iris_ritual::result::set(&mut won.result, "stability", summary);
    won
}

/// `cli._clipped_at_width`: `{"clipped": n}` for one width's clipping reading, or `None` where the count is not the whole story. A reading, not a verdict:
/// only the worst width keeps its full result, so what survives for the others has to say what the full result said. A capped width must never read as a
/// clean 0 beside a width that was read whole.
fn clipped_at_width(reading: Option<&Value>) -> Vec<(String, Value)> {
    let Some(r) = reading.filter(|r| r.get("measured") == Some(&Value::Bool(true))) else { return vec![("clipped".to_string(), Value::Null)] };
    let n = r.get("fully_clipped").cloned().unwrap_or(Value::Null);
    if r.get("truncated") != Some(&Value::Bool(false)) || r.get("unread_frames") != Some(&Value::Int(0)) {
        return vec![("clipped".to_string(), Value::Null), ("clipped_at_least".to_string(), n)];
    }
    vec![("clipped".to_string(), n)]
}

fn int_of(v: &Value) -> Option<i64> {
    match v {
        Value::Int(n) => Some(*n),
        _ => None,
    }
}

/// `cli._across_widths`: run at each width, report the WORST with a per-width breakdown. THE WORST WINS, for the reason `repeat` gives: reporting the best of
/// three widths would be a pass in exact proportion to how many widths happen to be fine, about an app that is broken at one of them. Among runs of EQUAL
/// severity the one carrying an ADVISORY finding wins (TR-08), so a width that read an advisory is never dropped behind a clean one that came first.
/// `run_at(width)` is one width's `_repeat`.
pub(crate) fn across_widths(widths: &[i64], height: i64, run_at: &mut dyn FnMut(i64) -> Run) -> Run {
    let mut runs: Vec<Run> = Vec::new();
    let mut breakdown: Vec<Value> = Vec::new();
    for &w in widths {
        let run = run_at(w);
        let verdict = run.result.get("verdict").and_then(Value::as_str).unwrap_or("unverified").to_string();
        let mut entry = vec![
            ("width".to_string(), Value::Int(w)),
            ("verdict".to_string(), Value::Str(verdict.clone())),
            ("overflow".to_string(), run.result.get("overflow").and_then(|o| o.get("overflow")).cloned().unwrap_or(Value::Null)),
        ];
        entry.extend(clipped_at_width(run.result.get("clipping")));
        if let Some(Value::List(adv)) = run.result.get("advisories").filter(|a| matches!(a, Value::List(l) if !l.is_empty())) {
            entry.push(("advisories".to_string(), Value::List(adv.iter().map(|a| a.get("verdict").cloned().unwrap_or(Value::Null)).collect())));
        }
        breakdown.push(Value::Dict(entry));
        runs.push(run);
    }
    let advisory = |r: &Run| usize::from(!matches!(r.result.get("advisories"), Some(Value::List(a)) if !a.is_empty()));
    let at = (0..runs.len())
        .min_by_key(|i| (iris_ritual::stability::verdict_severity(runs[*i].result.get("verdict").and_then(Value::as_str).unwrap_or("unverified")), advisory(&runs[*i])))
        .unwrap_or(0);
    let mut worst = runs.swap_remove(at);
    let agreed = {
        let mut seen: Vec<&str> = Vec::new();
        for e in &breakdown {
            let v = e.get("verdict").and_then(Value::as_str).unwrap_or("");
            if !seen.contains(&v) {
                seen.push(v);
            }
        }
        seen.len() <= 1
    };
    let verdict = worst.result.get("verdict").cloned().unwrap_or(Value::Null);
    let said_widths: Vec<String> = widths.iter().map(ToString::to_string).collect();
    let per: Vec<String> = breakdown.iter().map(|e| format!("{} -> {}", e.get("width").and_then(int_of).unwrap_or(0), e.get("verdict").and_then(Value::as_str).unwrap_or(""))).collect();
    let at_px = match worst.result.get("viewport") {
        Some(Value::List(v)) => v.first().and_then(int_of).unwrap_or(0),
        _ => 0,
    };
    let was = worst.result.get("reason").and_then(Value::as_str).unwrap_or("").to_string();
    iris_ritual::result::set(&mut worst.result, "widths", Value::Dict(vec![
        ("tried".to_string(), Value::List(widths.iter().map(|w| Value::Int(*w)).collect())),
        ("per_width".to_string(), Value::List(breakdown)),
        ("height".to_string(), Value::Int(height)),
        ("verdict".to_string(), verdict),
        ("agreed".to_string(), Value::Bool(agreed)),
    ]));
    iris_ritual::result::set(&mut worst.result, "reason", Value::Str(format!("{was} [at {at_px}px of {}: {}]", said_widths.join(", "), per.join("; "))));
    worst
}

/// Every cold run of one prepared request (`_repeat(lambda: once_at(window), ...)`), and the run that won with its own bytes. Shared by `shoot` and `verify`:
/// both drive the same browser over the same judge, and what differs is what the request declares and what is done with the answer. `raised_url` is the url an
/// invented `unverified` names for a run that raised (`getattr(args, "url", None) or ""`: a `verify` has no `url`).
pub(crate) fn execute(parsed: &Parsed, request: &Request, prepared: &oneshot::Prepared, discovery: Mode, env: &ProcessEnv, raised_url: &str) -> Run {
    let wants_out = parsed.value("--out").is_some_and(|p| !p.is_empty());
    // `type=float`: argparse already refused what `float()` refuses, so a value that is here reads
    let repeat_flag = parsed.value("--repeat").and_then(iris_verdict::pystr::float_from_str);
    let world = || World {
        env,
        chrome_override: std::env::var_os(discover::IRIS_CHROME_ENV),
        platform: Platform::current(),
        target: Target::current(),
        discovery,
        scheme_env: std::env::var_os(policy::ENV).map(|v| v.to_string_lossy().into_owned()),
    };
    let mut once = || {
        let world = world();
        // `on_capture=shot.append if args.out else None` and `on_film=sheet.append if args.film else None`: the bytes iris judged and the sheet it composed,
        // kept for `_finish`, and the winner's of a `--repeat` is the one written
        let shot: std::cell::RefCell<Option<Vec<u8>>> = std::cell::RefCell::new(None);
        let sheet: std::cell::RefCell<Option<Vec<u8>>> = std::cell::RefCell::new(None);
        let keep = |png: &[u8]| *shot.borrow_mut() = Some(png.to_vec());
        let keep_sheet = |bytes: &[u8]| *sheet.borrow_mut() = Some(bytes.to_vec());
        let hooks = Hooks { capture: wants_out.then_some(&keep as &dyn Fn(&[u8])), film: request.film_seconds.map(|_| &keep_sheet as &dyn Fn(&[u8])), ..Hooks::default() };
        match oneshot::run_prepared(request, &world, &hooks, prepared) {
            Outcome::Result(result) => Run { result, png: shot.borrow().clone(), sheet: sheet.borrow().clone() },
            // `judge` is always set, so a page that is reached is always judged: a run that answered nothing is a run that raised
            Outcome::Reached(_) => Run {
                result: iris_ritual::result::unverified(&iris_ritual::result::Unverified::new(raised_url, "this run raised RuntimeError: the page was reached and judged by nothing", !request.allow_all_hosts)),
                png: None,
                sheet: None,
            },
        }
    };
    repeat(repeat_flag, &mut once)
}

/// `cli._finish` for a run that won: the capture is written BEFORE the result is emitted, then the contact sheet. The result, with `out` and `film.path` named.
pub(crate) fn finish_run(won: Run, parsed: &Parsed, env: &ProcessEnv) -> Value {
    let door = Door::new(env);
    let outside = parsed.flags.contains(&"--outside-root");
    let result = finish(won.result, parsed.value("--out"), outside, won.png.as_deref(), &door);
    finish_film(result, parsed.value("--film"), outside, won.sheet.as_deref(), &door)
}

/// Answer `iris shoot` from this process's own environment.
#[must_use]
pub fn answer(parsed: &Parsed, discovery: Mode) -> Answer {
    let Some(request) = request_of(parsed) else {
        return Answer { stdout: String::new(), stderr: "iris: shoot: no url\n".to_string(), code: 70 };
    };
    // `cli.main` reaps expired sessions on the way past, after the parse and before the verb.
    let _ = crate::doctor::here(|w| crate::doctor::entry(w, false));
    let env = ProcessEnv;
    let world = World {
        env: &env,
        chrome_override: std::env::var_os(discover::IRIS_CHROME_ENV),
        platform: Platform::current(),
        target: Target::current(),
        discovery,
        scheme_env: std::env::var_os(policy::ENV).map(|v| v.to_string_lossy().into_owned()),
    };
    // EVERY REFUSAL THAT COMES BEFORE A BROWSER (`cmd_shoot` emits and returns before `_repeat` is reached): the refusal is the answer, ONCE, with no
    // `stability` and no run count. Repeating it would assert N cold starts that never happened, and `--out` and `--film` write nothing for it.
    let prepared = match oneshot::prepare(&request, &world) {
        Ok(p) => p,
        Err(refusal) => return Answer { stdout: crate::doctor::render_flat(iris_ritual::keyboard::keyboard_floor(refusal, request.keyboard), parsed.flags.contains(&"--json")), stderr: String::new(), code: 1 },
    };
    // THE OPERATOR'S INTERRUPT while the browser runs (P8-32 round 2): the Python's `finally` closes the browser and removes its profile directory, and the
    // process ends by the signal. The default disposition left the profile directory for a later orphan sweep.
    let scope = iris_proc::interrupt::Scope::install().ok();
    let won = match &prepared.widths {
        // ONE WIDTH BEHAVES EXACTLY AS TODAY (`--widths 1280` is byte-identical to no flag at all, or the flag changes what a verdict means for anyone who
        // uses it to ask about a single size): each width is one whole `_repeat`, at `(width, height)` where the height is the window's, else 800
        Some(widths) => {
            let height = prepared.window().map_or(800, |w| w.1);
            across_widths(widths, height, &mut |w| execute(parsed, &request, &prepared.at_window((w, height)), discovery, &env, &request.url))
        }
        None => execute(parsed, &request, &prepared, discovery, &env, &request.url),
    };
    drop(scope);
    // `cli._finish`: exit 0 only for `pass`; every other verdict is not green
    let result = iris_ritual::keyboard::keyboard_floor(finish_run(won, parsed, &env), request.keyboard);
    let code = i32::from(result.get("verdict").and_then(iris_verdict::Value::as_str) != Some("pass"));
    Answer { stdout: crate::doctor::render_flat(result, parsed.flags.contains(&"--json")), stderr: String::new(), code }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(verdict: &str, reason: &str, tag: u8) -> Run {
        let result = Value::Dict(vec![
            ("verdict".to_string(), Value::Str(verdict.to_string())),
            ("reason".to_string(), Value::Str(reason.to_string())),
            ("stability".to_string(), Value::Null),
        ]);
        Run { result, png: Some(vec![tag]), sheet: Some(vec![tag, tag]) }
    }

    fn repeated(flag: Option<f64>, runs: &[(&str, &str)]) -> (Run, usize) {
        let mut next = 0_usize;
        let mut once = || {
            let (v, r) = runs[next.min(runs.len() - 1)];
            next += 1;
            run(v, r, u8::try_from(next).unwrap())
        };
        let won = repeat(flag, &mut once);
        (won, next)
    }

    #[test]
    fn no_repeat_flag_is_one_run_and_no_stability_key_set() {
        let (won, ran) = repeated(None, &[("pass", "rendered")]);
        assert_eq!(ran, 1);
        assert_eq!(won.result.get("stability"), Some(&Value::Null), "a run that asked for no repeat reports none");
        assert_eq!(won.result.get("reason").and_then(Value::as_str), Some("rendered"));
    }

    #[test]
    fn the_worst_run_wins_with_its_own_capture_and_its_own_sheet() {
        // the picture and the contact sheet written beside the verdict are the WORST run's, never the last run's
        let (won, ran) = repeated(Some(3.0), &[("pass", "a"), ("fail:console", "b"), ("pass", "c")]);
        assert_eq!(ran, 3);
        assert_eq!(won.result.get("verdict").and_then(Value::as_str), Some("fail:console"));
        assert_eq!((won.png, won.sheet), (Some(vec![2]), Some(vec![2, 2])));
        let reason = won.result.get("reason").and_then(Value::as_str).unwrap().to_string();
        assert!(reason.starts_with("b [UNSTABLE across 3 runs: 1/3 fail:console, 2/3 pass; every run is a cold start"), "{reason}");
        let stability = won.result.get("stability").unwrap();
        assert_eq!((stability.get("stable"), stability.get("runs")), (Some(&Value::Bool(false)), Some(&Value::Int(3))));
    }

    #[test]
    fn a_count_that_is_not_a_number_runs_once_and_says_so_and_an_absurd_one_is_clamped() {
        let (won, ran) = repeated(Some(f64::NAN), &[("pass", "a")]);
        assert_eq!(ran, 1, "nan is not 'as many as allowed'");
        let stability = won.result.get("stability").unwrap();
        assert_eq!(stability.get("note").and_then(Value::as_str), Some("the repeat count nan is not a finite number, so iris ran once"));
        assert_eq!(stability.get("stable"), Some(&Value::Bool(true)));
        let (_, ran) = repeated(Some(1e9), &[("pass", "a")]);
        assert_eq!(ran, 50, "the ceiling");
        for flag in [0.0, -1.0, f64::NEG_INFINITY] {
            assert_eq!(repeated(Some(flag), &[("pass", "a")]).1, 1, "{flag}");
        }
    }

    #[test]
    fn a_pass_is_reported_only_when_every_run_passed() {
        let (won, _) = repeated(Some(2.0), &[("pass", "a"), ("unverified:unsettled", "b")]);
        assert_eq!(won.result.get("verdict").and_then(Value::as_str), Some("unverified:unsettled"));
        let (won, _) = repeated(Some(2.0), &[("pass", "a"), ("pass", "b")]);
        assert_eq!(won.result.get("verdict").and_then(Value::as_str), Some("pass"));
        assert!(won.result.get("reason").and_then(Value::as_str).unwrap().contains("2/2 runs agreed"));
    }
}
