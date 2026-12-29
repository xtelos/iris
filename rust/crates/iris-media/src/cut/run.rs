//! `cut._run` from the browser on (P8-47 stages 3 to 5): the Chrome pass, then `_finish` (which, for `--gif`, runs the GIF pass over the film the first pass made).
//!
//! [`front::judge`](super::front::judge) answers everything that comes BEFORE a browser; a request it passes is a [`Ready`](super::front::Ready), and [`run_mp4`] takes it from there. Never raises: every
//! outcome is a named state, as `run`'s is.

use iris_state::outpath::Door;
use iris_verdict::Value;

use super::audio::AudioPass;
use super::chrome::{self, PassError, World};
use super::finish::{self, result, GifRun, Request};
use super::front::Ready;
use super::util::{printable, round_to};

/// The `IRIS_CONFORMANCE_FORCED` value of the one forced edit of this row: the pass's wall limit (a LOCAL of the frozen `_chrome_pass`, twice the film plus 60 s) swapped for one second
/// (`limit = 1.0`). A release build has no such door (`iris_ritual::seam`).
pub const FORCED_LIMIT: &str = "cut.chrome_pass.limit=1";

/// What `run` asks of the pass besides the plan.
pub struct Run<'a> {
    pub out: &'a str,
    pub outside_root: bool,
    /// `text.printable(str(probe.version), 120)`.
    pub browser_version: &'a str,
    /// `--audio-offset-ms` as the parser made it (milliseconds); the pass is given `round(ms / 1000, 4)` seconds.
    pub audio_offset_ms: Option<f64>,
}

/// `_chrome_pass` and `_finish` over a request that cleared every check before the browser. `progress` is `cli.cmd_cut`'s reporter (`cut AT / TOTAL s` on stderr, at most one a second).
pub fn run_mp4(ready: &Ready, run: &Run<'_>, world: &World<'_>, door: &Door<'_>, progress: &mut dyn FnMut(f64, f64)) -> Value {
    let limit = iris_ritual::seam::forced_is(FORCED_LIMIT).then_some(1.0);
    // `--audio`: the page is handed the bytes that were judged, which with `--audio-normalize` are the NORMALISED file's, judged again (`_run`'s `pass_audio` reads `facts["sent"]`)
    let supplied = ready.audio.as_ref().map(|facts| {
        let j = facts.sent();
        AudioPass { data: &j.data, duration_bound_s: j.scan.duration_bound_s, channels: j.scan.channels, override_s: run.audio_offset_ms.map(|ms| round_to(ms / 1000.0, 4)) }
    });
    let fact = match chrome::chrome_pass_audio(world, &ready.take_abs, &ready.take_sha256, ready.take_bytes, &ready.plan, progress, limit, supplied.as_ref()) {
        Ok(f) => f,
        Err(PassError::Failed(e)) => return result(&e.state, Some(&e.reason)),
        Err(PassError::NotStarted { state, reason }) => return result(&state, Some(&printable(&reason, 300))),
        Err(PassError::Driven(class, _)) => return result("unverified:cut-failed", Some(&format!("the browser could not be driven ({class})"))),
    };
    let tmp = iris_state::dirs::temp_dir(world.env).unwrap_or_default();
    let req = Request {
        plan: &ready.plan,
        take_abs: &ready.take_abs,
        take_bytes: ready.take_bytes,
        take_sha: &ready.take_sha256,
        take_info: &ready.take_info,
        doc: &ready.sidecar,
        side_path: &ready.sidecar_path,
        side_sha: &ready.sidecar_sha256,
        out: run.out,
        outside_root: run.outside_root,
        browser_version: run.browser_version,
        idle_trim: ready.idle_trim.as_ref(),
        tmp: &tmp,
        audio: ready.audio.as_ref(),
    };
    let gif = ready.gif.as_ref().map(|(req, loaded)| GifRun { req, loaded, world, progress });
    finish::finish(&req, &fact, door, gif)
}
