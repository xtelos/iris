//! `iris checks`, `iris graduation status|record` (SPEC C-26, P8-29) and `iris timeline validate` (P8-45): the three side entry points of the frozen Python,
//! `python3 -m iris.checks`, `python3 -m iris.graduation` and `python3 -m iris.timeline_schema`, as native subcommands. Without them, deleting Python would leave
//! no way to prove a check, to record a graduation or to validate a sidecar. The spellings are ADDITIONS under C-13: the frozen Python has no such verb, so the generated grammar (and the root's list of verbs)
//! stays the Python's own, and the front answers these before it consults the routing table, as it answers `iris browser`.
//!
//! `iris checks [--list] [CHECK ...]` runs the planted proof natively and exits 0 (every proof proven), 1 (a proof not proven: the finding) or 2
//! (blind: iris could not look; or an unknown check name), exactly as `python3 -m iris.checks` does. `iris graduation status [CHECK ...] [--json]`
//! reads the ledger; `iris graduation record CHECK (--file PATH | --url URL | --private URL) --label clean|defect --label-source fixture|human
//! [--dry-run]` runs ONE page through the real page-checks verify and appends what that run said (exit 0 recorded, 1 refused, 2 usage).
//!
//! **Where the planted pages and the ledger are.** Inside the binary (cutover): `iris_ritual::assets` compiles in the tracked `iris/planted/*.html` and
//! `iris/graduation.json`, and a copy of the binary anywhere judges as the checkout's build does. Nothing is read from a checkout, so a binary copied out of one no longer
//! demotes every `fail:` to `unverified:unproven-check`. The embedded ledger is read only: `graduation record` (without `--dry-run`) is refused before a browser runs.
//! A conformance build (the one the harness and the pair tests build) also reads three variables a release build never does, so a test runs against a private ledger and
//! never the box's real one: `IRIS_GRADUATION_LEDGER` (the ledger file), `IRIS_PLANTED_DIR` (the planted pages) and `IRIS_CHECKOUT` (the checkout a `fixture:` page lives
//! in). Neither is an authority a caller can widen in a release build.
//!
//! `iris timeline validate [--film <take.mp4>] <sidecar.json>...` is `python3 -m iris.timeline_schema` with the same arguments, exit codes (0 every file holds the
//! schema, 1 a problem or an unreadable file, 2 usage) and output, byte for byte, except the usage line's program name (`iris timeline validate`, as `iris graduation`'s
//! says `iris graduation`). It reads no browser, no ledger and no planted page, so it never asks `places()`.

use std::ffi::OsString;
use std::path::PathBuf;

use iris_browser::discover::{self, Mode};
use iris_browser::pin::Target;
use iris_ritual::graduation::{self, Ctx, Out};
use iris_ritual::proof::{self, BrowserVerifier, World};
use iris_state::dirs::{Platform, ProcessEnv};

use crate::route::Answer;

/// Where the planted pages, the ledger and the checkout are.
struct Places {
    planted: PathBuf,
    ledger: Option<PathBuf>,
    root: PathBuf,
}

/// The checkout a conformance build is pointed at, by the layout above its binary (a conformance build only: a shipped build has no checkout, `doctor::checkout`).
#[cfg(feature = "conformance")]
fn layout() -> Option<PathBuf> {
    crate::doctor::checkout()
}

fn places() -> Result<Places, String> {
    #[cfg(feature = "conformance")]
    {
        let var = |n: &str| std::env::var_os(n).filter(|v| !v.is_empty()).map(PathBuf::from);
        if let (Some(planted), Some(ledger)) = (var("IRIS_PLANTED_DIR"), var("IRIS_GRADUATION_LEDGER")) {
            let root = var("IRIS_CHECKOUT").or_else(layout).unwrap_or_else(|| planted.clone());
            return Ok(Places { planted, ledger: Some(ledger), root });
        }
        // a harness case with no override reads the checkout the harness names, as every case recorded against the frozen Python does
        if let Some(root) = layout() {
            return Ok(Places { planted: root.join("iris").join("planted"), ledger: Some(root.join("iris").join("graduation.json")), root });
        }
    }
    Ok(Places { planted: iris_ritual::assets::planted_dir(), ledger: Some(iris_ritual::assets::ledger_path()), root: iris_ritual::assets::root() })
}

/// The judge a native `shoot` asks the page-checks verify to be: where the planted pages, the ledger and the checkout are (compiled in, in a shipped build). A place that
/// cannot be found is a path that holds nothing, so a `fail:` is demoted for want of its proof (fail-closed), never asserted without one.
#[must_use]
pub fn judge_for(contrast: bool, a11y: bool) -> iris_ritual::oneshot::Judge {
    let (planted, ledger, root) = match places() {
        Ok(p) => (p.planted, p.ledger.unwrap_or_default(), p.root),
        Err(_) => (PathBuf::from("/nonexistent/iris/planted"), PathBuf::from("/nonexistent/iris/graduation.json"), PathBuf::from("/nonexistent")),
    };
    iris_ritual::oneshot::Judge { contrast, a11y, ledger, planted, root }
}

fn answer(out: Out) -> Answer {
    Answer { stdout: out.stdout, stderr: out.stderr, code: out.code }
}

fn strings(args: &[OsString]) -> Vec<String> {
    args.iter().map(|a| a.to_string_lossy().into_owned()).collect()
}

/// `iris timeline validate ...`: `python3 -m iris.timeline_schema ...` natively. Any other word after `timeline` is a usage error (the frozen module has no verbs).
fn timeline(words: &[String]) -> Answer {
    if words.first().map(String::as_str) != Some("validate") {
        return Answer { stdout: String::new(), stderr: format!("{}\n", iris_ritual::timeline_schema::USAGE), code: 2 };
    }
    let out = iris_ritual::timeline_schema::main(&words[1..]);
    Answer { stdout: out.stdout, stderr: out.stderr, code: out.code }
}

/// The answer to `iris checks ...`, `iris graduation ...` or `iris timeline validate ...`, or `None` when `args` is none of them.
#[must_use]
pub fn intercept(args: &[OsString], discovery: Mode) -> Option<Answer> {
    let first = args.first()?.to_str()?;
    if first == "timeline" {
        return Some(timeline(&strings(&args[1..])));
    }
    if first != "checks" && first != "graduation" {
        return None;
    }
    let words = strings(&args[1..]);
    let env = ProcessEnv;
    let world = World { env: &env, chrome_override: std::env::var_os(discover::IRIS_CHROME_ENV), platform: Platform::current(), target: Target::current(), discovery };
    let where_ = match places() {
        Ok(p) => p,
        Err(why) => return Some(Answer { stdout: String::new(), stderr: format!("{why}\n"), code: 1 }),
    };
    let ledger = where_.ledger.clone().unwrap_or_else(|| where_.root.join("iris").join("graduation.json"));
    let ctx = Ctx::new(&env, ledger.clone(), where_.planted.clone(), where_.root.clone());
    // THE OPERATOR'S INTERRUPT while a proof browser runs (P8-32 round 2): the browser and its profile directory are ended and removed, then the process ends by
    // the signal, as a shoot's does. Installed for the whole of either verb: a status read opens no browser and registers nothing.
    let scope = iris_proc::interrupt::Scope::install().ok();
    let out = if first == "checks" {
        answer(proof::checks_main(&ctx, &world, &where_.planted, &words))
    } else {
        let mut verifier = BrowserVerifier { world: &world, gate_dir: where_.planted.clone(), ledger, root: where_.root.clone() };
        answer(graduation::main(&ctx, &words, &mut verifier))
    };
    drop(scope);
    Some(out)
}
