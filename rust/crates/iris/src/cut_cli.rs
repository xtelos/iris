//! `iris cut TAKE --aspect A --out FILE` (P8-47): `cmd_cut` in the frozen `iris/cli.py` over [`iris_media::cut`]. Post-production, CLI ONLY, never a verdict and never evidence: a second lossy pass
//! whose sidecar carries `derived_from` hashes, what was removed and the measured generation loss. It is NOT part of the MCP server loop (a real-time pass would block every sibling's iris calls
//! for its whole length), so there is no `iris_cut` tool, no module under `mcp/` names the media crate, and `iris-mcp` does not depend on it (`tests/vendor_scope.rs`).
//!
//! **Who answers, by stage of the row.** STAGE 2: every answer that comes BEFORE a browser exists is native: the flag judgements (`--gif-fps`, `--gif-width`, a rate or width with no `--gif`, a
//! film name and a GIF name that disagree, audio beside a GIF, an offset or a normalise with no audio), the vendored encoder's re-hash (`refused:vendor-mismatch`, D-18), the take and its
//! sidecar, the schema, the film's hash and box tree, the plan (`refused:aspect` for a film too small, `refused:no-frames`, `refused:gif-frames`), the one out-path door and "already exists", the
//! supplied audio (`iris_media::audio_in`), `refused:no-browser` (C-21), the armed test clock (C-30) and the shell probe. STAGE 3: a request for an mp4 (a plain, drawn, zoom-fit, hidden, trimmed or
//! ramped cut, with no `--gif` and no `--audio`) is then CUT here, by the media crate's Chrome pass in the cut's own network-blackholed browser (D-19), and its sidecar is written. STAGE 5: a request
//! for `--audio` (the caller's file, muxed by Chrome) is cut here too, with the D-12 page script, and so is `--audio` with `--audio-normalize` (P8-48 stage 4: the judge runs `loudnorm` through the media crate's
//! `ffmpeg` adapter into a private `iris-cut-audio-` directory, and the interrupt scope is installed BEFORE the judging, which can now run a child for up to 300 s). Nothing is handed to the frozen Python (P8-48c stage 4): a run
//! whose working directory or temporary directory the front cannot name as text is a named refusal (`refused:take` or `refused:out`, `unverified:ffmpeg-failed`). STAGE 4: a request
//! for `--gif` is cut here too: the same Chrome pass makes the film, which is handed to a second scratch browser (network-blackholed, its rule read back from the running process) that samples it into a GIF
//! with the vendored encoder, re-hashed before the take is read; only the GIF and its sidecar are written.

use std::ffi::OsString;
use std::io::Write as _;
use std::path::Path;

use iris_browser::discover::{self, Discovery, Mode};
use iris_browser::probe;
use iris_media::cut::chrome;
use iris_media::cut::front::{self, Ask};
use iris_media::cut::run::{run_mp4, Run};
use iris_media::cut::util::printable;
use iris_state::dirs::ProcessEnv;
use iris_state::outpath::Door;
use iris_state::testclock;
use iris_verdict::Value;

use crate::argparse::Parsed;
use crate::route::Answer;

fn flag(parsed: &Parsed, name: &str) -> bool {
    parsed.flags.contains(&name)
}

/// An `int` the parser made of `--gif-fps` or `--gif-width`: an integer past 64 bits is still an integer (`check_gif_args` prints it).
fn int_of(parsed: &Parsed, name: &str) -> Option<Value> {
    parsed.value(name).and_then(crate::types::py_int_text).and_then(|t| Value::int_from_decimal(&t))
}

/// The request `cmd_cut` hands `cut.run`, from a clean parse. `None` for an argv the grammar would have refused (a missing required argument: unreachable after a clean parse).
fn ask_of(parsed: &Parsed) -> Option<Ask> {
    Some(Ask {
        take: parsed.value("take")?.to_string(),
        out: parsed.value("--out")?.to_string(),
        aspect: parsed.value("--aspect")?.to_string(),
        timeline: parsed.value("--timeline").map(str::to_string),
        outside_root: flag(parsed, "--outside-root"),
        cursor_style: parsed.value("--cursor-style").map(str::to_string),
        zoom_fit: flag(parsed, "--zoom-fit"),
        audio: parsed.value("--audio").map(str::to_string),
        audio_offset_ms: match parsed.value("--audio-offset-ms") {
            Some(t) => Some(iris_verdict::pystr::float_from_str(t)?),
            None => None,
        },
        audio_normalize: flag(parsed, "--audio-normalize"),
        gif: flag(parsed, "--gif"),
        gif_fps: int_of(parsed, "--gif-fps"),
        gif_width: int_of(parsed, "--gif-width"),
        ramps: !flag(parsed, "--no-ramps"),
        ramp_badge: !flag(parsed, "--no-ramp-badge"),
        trim_idle: flag(parsed, "--trim-idle"),
    })
}

/// `cli._emit(res, args.json)` of a cut's answer and the exit code `cmd_cut` gives it: 0 only for the state `cut`, which no answer of this stage is.
fn emit(res: Value, as_json: bool) -> Answer {
    let code = i32::from(res.get("state").and_then(Value::as_str) != Some("cut"));
    Answer { stdout: crate::doctor::render_flat(res, as_json), stderr: String::new(), code }
}

/// A vendor directory to read the encoder from, or `None` for the encoder compiled into this binary (cutover: a shipped build has no checkout, `doctor::checkout`, so it always re-hashes its own
/// copy against the literal pin; a conformance build points a case at the tree it edited. The media crate's vendor module is the one that names the file).
fn vendor_dir() -> Option<std::path::PathBuf> {
    crate::doctor::checkout().map(|c| c.join("iris").join("vendor"))
}

/// What the browser the frozen module would find says before a pass: the binary to run and the version it printed, or the refusal (`_run`'s tail up to `Browser`).
///
/// `paths.chrome_shell()` is None -> `refused:no-browser` (C-21: the sentence names `iris browser install`, as every native verb's does); the armed test clock -> `refused:test-clock` (C-30, named for what
/// it is, not as a browser that does not run); a binary that does not answer `--version` -> `refused:no-browser`, `chrome-headless-shell does not run (...)`, in the Python's words.
fn no_browser(discovery: Mode) -> Result<(OsString, String), Value> {
    let env = ProcessEnv;
    let world = crate::observe_cli::world_of(&env, discovery);
    let found = discover::discover_with(world.discovery, world.chrome_override.as_deref(), world.env, world.target);
    let exec = match found {
        Discovery::Found { exec, .. } => exec,
        other => {
            let reason = match &other {
                Discovery::OverrideMissing { value } => format!("chrome-headless-shell not installed: {}={value}, and iris cannot see anything there", discover::IRIS_CHROME_ENV),
                Discovery::InstalledRefused { reason } => format!("chrome-headless-shell not installed: {reason}"),
                _ => "chrome-headless-shell not installed; run: iris browser install".to_string(),
            };
            return Err(front::result("refused:no-browser", &reason, &Value::Dict(vec![])));
        }
    };
    if testclock::arm(&env).is_some() {
        // P8-13 (C-30): named for what it is, not as a browser that does not run (the probe refuses too)
        return Err(front::result(testclock::REFUSED, &testclock::refusal("run a cut"), &Value::Dict(vec![])));
    }
    let probed = probe::probe_shell(&exec, probe::TIMEOUT, None);
    if probed.state != "ok" {
        let why = probed.error.as_deref().unwrap_or("None");
        return Err(front::result("refused:no-browser", &format!("chrome-headless-shell does not run ({})", printable(why, 200)), &Value::Dict(vec![])));
    }
    Ok((exec, printable(probed.version.as_deref().unwrap_or("None"), 120)))
}

/// `cli.cmd_cut`'s reporter: `cut AT / TOTAL s` on stderr, at most one a second (a cut is real-time bound, so the line is written as the pass runs and never held for the answer).
fn reporter() -> impl FnMut(f64, f64) {
    let mut last: Option<std::time::Instant> = None;
    move |at, total| {
        let now = std::time::Instant::now();
        if last.is_none_or(|l| now.duration_since(l).as_secs_f64() >= 1.0) {
            last = Some(now);
            let mut err = std::io::stderr();
            let _ = write!(err, "cut {at:.1} / {total:.1} s\n");
            let _ = err.flush();
        }
    }
}

/// Decide who answers `iris cut`.
///
/// Everything before a browser is native (stage 2). A request for an mp4, a GIF or an mp4 with the caller's audio is then cut here: the Chrome pass (with the audio's decode and calibration for `--audio`,
/// stage 5), the GIF pass for `--gif`, the sidecar and the write (stages 3 to 5, D-19: the cut's own browsers are network-blackholed). `--audio-normalize` runs the adapter inside
/// `front::judge_here`, so nothing of `cut` is handed to the Python: an environment this build cannot name as text (a working directory, a temporary directory or an artifact root that is not UTF-8)
/// is a named refusal in the cut's own shape (P8-48c stage 4, D-21b).
#[must_use]
pub fn decide(parsed: &Parsed, discovery: Mode) -> Answer {
    let Some(ask) = ask_of(parsed) else { return crate::route::parse_left_none(parsed.path, "take, --aspect or --out") };
    let as_json = flag(parsed, "--json");
    let env = ProcessEnv;
    let door = Door::new(&env);
    let vendor = vendor_dir();
    // `cli.main` reaps expired sessions on the way past, after the parse and before the verb
    crate::verbs::reap();
    // The scope comes BEFORE the judging: `--audio-normalize` runs `ffmpeg` (up to 300 s) from the judge, and a ctrl-C then must end the child's group, remove the private directories and end this
    // process BY the signal, as the Python's `KeyboardInterrupt` unwinds the `finally` of `_prepare_audio`.
    let scope = iris_proc::interrupt::Scope::install().ok();
    let ready = match front::judge_here(&ask, &env, &door, vendor.as_deref()) {
        Ok(ready) => ready,
        Err(stop) => {
            drop(scope);
            return emit(front::answer(&stop), as_json);
        }
    };
    let (exec, version) = match no_browser(discovery) {
        Ok(found) => found,
        Err(res) => {
            drop(scope);
            return emit(res, as_json);
        }
    };
    let judged = crate::observe_cli::world_of(&env, discovery);
    let recheck = || judged.recheck(Path::new(&exec));
    let world = chrome::World { env: &env, platform: iris_state::dirs::Platform::current(), exe: Path::new(&exec), recheck: &recheck };
    let run = Run { out: &ask.out, outside_root: ask.outside_root, browser_version: &version, audio_offset_ms: ask.audio_offset_ms };
    let res = run_mp4(&ready, &run, &world, &door, &mut reporter());
    drop(scope);
    emit(res, as_json)
}
