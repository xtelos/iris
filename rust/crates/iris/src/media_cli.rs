//! `iris media remux SOURCE OUT` (P8-48 stage 2): `cmd_media_remux` in the frozen `iris/cli.py` over [`iris_media::ffmpeg::pipeline`]. Post-production, CLI ONLY, never a verdict and never evidence: a
//! `--chunked` take (or any mp4) copied into a progressive mp4 with a real `mvhd` duration, the streams COPIED and never re-encoded, by an optional `ffmpeg` that is DETECTED by capability and never
//! required. A box with no capable `ffmpeg` refuses by name and writes nothing; a failure, a timeout, a capped or killed child, an output that fails its checks and ctrl-C each leave the output directory
//! untouched and no private directory and no process behind.
//!
//! WHO ANSWERS. Every invocation of the verb that parses is answered here: the refusals before a child exists (the test clock, the capability, the input, the output door, "already exists"), the run, and
//! the write. Nothing is handed to the frozen Python (P8-48c stage 4): a temporary-directory variable, a working directory or an artifact root that is not text (the Python carries such a name
//! through and the front cannot) is a named refusal in the state each step already has, `unverified:ffmpeg-failed` for the temporary directory, `refused:input` or `refused:take` for a working
//! directory beside a relative path and `refused:out` for an artifact root (D-21b, `conformance/ALLOWED-DIFFERENCES.md`, `non-utf8-path-is-refused-by-name`).
//!
//! The reap comes first (`cli.main` reaps expired sessions on the way past, after the parse and before the verb), and the interrupt scope is installed before the work, so a ctrl-C during the probe or the
//! run ends the child's group and removes the private directory, and then ends this process BY the signal (`iris_proc::interrupt`).
//!
//! `iris-media`'s `ffmpeg` module is the ONLY code that names `IRIS_FFMPEG` or starts the tool; this module names neither.
//!
//! **`iris doctor --media`** (P8-48 stage 3, [`doctor`]): `cmd_doctor_media` in the frozen `iris/cli.py` over [`iris_media::doctor_media`]. CLI ONLY, on purpose: it LAUNCHES a browser (a scratch target, network-blackholed
//! by D-20, whose profile directory is removed on every path), and `iris_doctor` keeps its `readOnlyHint` only because its probe writes nothing. So `route::decide` hands the flag here, and
//! [`crate::doctor`] (which the MCP server uses) never names the media crate: the MCP `iris_doctor` builds `doctor --json` whatever its arguments say, starts no browser and has no `media` property
//! (`tests/mcp_seams.rs`). This module owns the browser discovery and the `--version` probe, as `doctor` does, and hands the result to the media crate, which names neither.

use std::path::Path;

use iris_browser::discover::{self, Discovery, Mode};
use iris_browser::probe;
use iris_media::doctor_media::{self, Options, Probed, Shell};
use iris_media::ffmpeg::pipeline::{remux, Request};
use iris_media::ffmpeg::Bounds;
use iris_state::dirs::{Platform, ProcessEnv};
use iris_state::outpath::Door;
use iris_state::testclock;
use iris_verdict::Value;

use crate::argparse::Parsed;
use crate::route::Answer;

/// `cli._emit(res, args.json)` of a remux answer and the exit code `cmd_media_remux` gives it: 0 only for the state `remuxed`.
fn emit(res: Value, as_json: bool) -> Answer {
    let code = i32::from(res.get("state").and_then(Value::as_str) != Some("remuxed"));
    Answer { stdout: crate::doctor::render_flat(res, as_json), stderr: String::new(), code }
}

/// Decide who answers `iris media remux`, and answer.
#[must_use]
pub fn decide(parsed: &Parsed) -> Answer {
    let (Some(source), Some(out)) = (parsed.value("source"), parsed.value("out")) else { return crate::route::parse_left_none(parsed.path, "source or out") };
    let outside_root = parsed.flags.contains(&"--outside-root");
    let as_json = parsed.flags.contains(&"--json");
    // `cli.main` reaps expired sessions on the way past, after the parse and before the verb
    crate::verbs::reap();
    let scope = iris_proc::interrupt::Scope::install().ok();
    let env = ProcessEnv;
    let door = Door::new(&env);
    let request = Request { source, out, outside_root, timeout_s: None };
    let answered = remux(&env, &door, &request, &Bounds::current());
    drop(scope);
    emit(answered, as_json)
}

/// `cmd_doctor_media`'s print: `--json` is `json.dumps(report, indent=2)` (NO `arm` stamp: the report is no verdict, and the golden has none), else one `render` line each. Exit 0 only when the
/// BROWSER check ran: an absent or incapable ffmpeg is reported as optional and is never an error here.
fn emit_doctor(report: &Value, as_json: bool) -> Answer {
    let stdout = if as_json {
        format!("{}\n", iris_script::pyrepr::dumps_indent2(report))
    } else {
        doctor_media::render(report).iter().map(|line| format!("{}\n", iris_script::pyrepr::for_stdout(line))).collect()
    };
    Answer { stdout, stderr: String::new(), code: i32::from(report.get("ok") != Some(&Value::Bool(true))) }
}

/// Answer `iris doctor --media [--json]`: discover the browser as `doctor` does, run the `--version` probe (the armed test clock refuses it, C-30), check WebCodecs in the scratch browser, report ffmpeg beside it.
///
/// The reap comes first (`cli.main` reaps expired sessions after the parse and before the verb) and the interrupt scope is installed before the work, so a ctrl-C during the check ends the browser's group and
/// removes the profile directory, and then ends this process BY the signal.
#[must_use]
pub fn doctor(parsed: &Parsed, discovery: Mode) -> Answer {
    let as_json = parsed.flags.contains(&"--json");
    let env = ProcessEnv;
    // A temporary-directory variable that is not UTF-8 is refused by name (D-21b, P8-48c stage 4): the scratch browser's profile directory and the ffmpeg probe's private directory are made under it, and
    // this build carries a path as text, so the report would say `unprobed` and `unchecked` where the Python answers `ok`. One line on stderr, exit 1, before the reap and before anything is launched.
    if let Err(iris_state::dirs::TempDirError::NotUnicode(name)) = iris_state::dirs::temp_candidates(&env) {
        return Answer {
            stdout: String::new(),
            stderr: format!("iris: doctor --media: the environment variable {name} is not UTF-8, so no temporary directory was chosen for the check; iris reads paths as text\n"),
            code: 1,
        };
    }
    crate::verbs::reap();
    let scope = iris_proc::interrupt::Scope::install().ok();
    let world = crate::observe_cli::world_of(&env, discovery);
    let found = discover::discover_with(world.discovery, world.chrome_override.as_deref(), world.env, world.target);
    let probed = match &found {
        Discovery::Found { exec, .. } => {
            let armed = testclock::arm(&env).map(|_| testclock::refusal("run the browser probe"));
            let p = probe::probe_shell(exec, probe::TIMEOUT, armed.as_deref());
            Some((Path::new(exec), Probed { state: p.state.to_string(), version: p.version, error: p.error }))
        }
        _ => None,
    };
    let recheck = || match &found {
        Discovery::Found { exec, .. } => discover::recheck(world.discovery, world.chrome_override.as_deref(), world.env, world.target, Path::new(exec)),
        _ => Ok(()),
    };
    let shell = match (&found, probed) {
        (_, Some((exe, probe))) => Shell::Found { exe, probe, recheck: &recheck },
        (Discovery::InstalledRefused { reason }, None) => Shell::Absent { refused: Some(reason) },
        _ => Shell::Absent { refused: None },
    };
    let report = doctor_media::media_report(&env, Platform::current(), &shell, &Options::default());
    drop(scope);
    emit_doctor(&report, as_json)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(ok: bool) -> Value {
        Value::Dict(vec![
            ("ok".to_string(), Value::Bool(ok)),
            ("note".to_string(), Value::Str("n".into())),
            ("browser".to_string(), Value::Dict(vec![("state".to_string(), Value::Str(if ok { "ok" } else { "absent" }.into())), ("webcodecs".to_string(), Value::Null)])),
            ("ffmpeg".to_string(), Value::Dict(vec![("available".to_string(), Value::Bool(false)), ("reason".to_string(), Value::Null)])),
        ])
    }

    #[test]
    fn the_exit_code_is_a_claim_about_the_browser_check_and_the_json_has_no_arm_stamp() {
        let ok = emit_doctor(&report(true), true);
        let not_ok = emit_doctor(&report(false), true);
        assert_eq!((ok.code, not_ok.code), (0, 1));
        assert!(ok.stdout.starts_with("{\n  \"ok\": true,\n  \"note\": \"n\",\n  \"browser\": {"), "{}", ok.stdout);
        assert!(!ok.stdout.contains("\"arm\""), "the report is no verdict: {}", ok.stdout);
        assert!(ok.stdout.ends_with("}\n") && ok.stderr.is_empty());
    }

    #[test]
    fn the_human_form_is_one_render_line_each() {
        let human = emit_doctor(&report(false), false);
        assert_eq!(human.code, 1);
        assert!(human.stdout.starts_with("browser          absent\nwebcodecs        unknown\n"), "{}", human.stdout);
        assert!(human.stdout.ends_with("ok               no\nnote             n\n"), "{}", human.stdout);
    }
}
