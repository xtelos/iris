//! `iris cut`, the Chrome-native second pass over a take (P8-47). STAGE 1: the PLANNER, pure. STAGE 2: the FRONT DOOR, every answer before a browser exists. STAGES 3 AND 4: the Chrome pass and `--gif`.
//!
//! The frozen `iris/cut.py` says `THE PLAN IS PURE (plan)`: a function of the timeline, an aspect and a source size, with no browser, no clock and no file. This module is that half, float for
//! float and key for key, because the sidecar's key order is held Exact (Q-10) and a conformance golden reads key SETS, so only a differential over ordered JSON can see an order or a last bit.
//!
//! * [`consts`]: the constants, by their Python names;
//! * [`util`], [`geom`]: `min`/`max`/`round`/`%g` as Python does them, and the small readers of a timeline;
//! * [`trim`]: the crop follow, the fit spans, the hidden steps, the protected, removed and kept spans, and `--trim-idle`'s spans;
//! * [`ramps`]: speed ramps and their badge;
//! * [`draw`]: placed captions, the cursor track and the click ripples (section 1b);
//! * [`zoomfit`]: the zoom fit, the magnifier inset and the zoom report (section 1c);
//! * [`plan`]: [`plan::Plan`] and [`plan::plan`];
//! * [`clock`]: the measured output clock and its two maps;
//! * [`front`]: `run` / `_run` up to the browser (stage 2): every answer the cut gives before a browser exists;
//! * [`vendor`]: the vendored GIF encoder read and re-hashed at run time (D-18);
//! * [`args`]: `_run_config`, the GIF and audio flag judgements and the audio offset and extent (pure helpers of the run);
//! * [`chrome`], [`run`], [`finish`], [`notes`] (stage 3): the cut's own browser (an `iris-cut-` profile, a slot, the pid and `/proc/<pid>/exe` read back, reaped, network-blackholed: D-19), the Chrome pass, `_finish` for an mp4 and the sidecar's static sentences;
//! * [`gif`] (stage 4): `read_gif`, the network monitor (`network_urls`, `resolver_rules_in`, `rule_in_process`), `_gif_pass` and `_gif_stage`, and the GIF blocks of `_finish`.
//!
//! * [`audio`] (stage 5): `--audio`: the audio's decode, its calibration, the sidecar's `audio` block and the resync rows, with D-12's page script and upper-bound report. `--audio` with `--audio-normalize` is carried since P8-48 stage 4: [`front`] runs `loudnorm` through [`crate::ffmpeg`] before a browser exists, and [`finish`] writes the adapter's `normalized` block and its `post` entry after `audio-mux`.

pub mod args;
pub mod audio;
pub mod chrome;
pub mod clock;
pub mod consts;
pub mod draw;
pub mod east_asian;
pub mod finish;
pub mod front;
pub mod geom;
pub mod gif;
pub mod notes;
pub mod plan;
pub mod ramps;
pub mod run;
pub mod trim;
pub mod util;
pub mod vendor;
pub mod zoomfit;

use iris_verdict::Value;

use self::consts::CURSOR_STYLES;
use self::util::{d, printable};

/// `CutRefused`: a request the cut will not run. `state` is the named `refused:*`.
#[derive(Clone, Debug, PartialEq)]
pub struct CutRefused {
    pub state: String,
    pub reason: String,
    pub detail: Value,
}

impl CutRefused {
    #[must_use]
    pub fn new(state: &str, reason: &str) -> CutRefused {
        CutRefused { state: state.to_string(), reason: reason.to_string(), detail: d(vec![]) }
    }
}

/// `CutFailed`: a pass that ran and could not produce a film it stands behind. `state` is an `unverified:*`.
#[derive(Clone, Debug, PartialEq)]
pub struct CutFailed {
    pub state: String,
    pub reason: String,
}

/// `check_cursor_style(style)`: `None` or one of `CURSOR_STYLES`; anything else is `CutRefused("refused:cursor-style")`.
pub fn check_cursor_style(style: &Value) -> Result<Option<String>, CutRefused> {
    match style {
        Value::Null => Ok(None),
        Value::Str(s) if CURSOR_STYLES.contains(&s.as_str()) => Ok(Some(s.clone())),
        other => {
            let shown = match other {
                Value::Str(s) => iris_script::pyrepr::str_repr(&printable(s, 40)),
                o => iris_script::pyrepr::repr_or_big(o),
            };
            Err(CutRefused::new("refused:cursor-style", &format!("cursor style {shown} is not one of {}", CURSOR_STYLES.join(", "))))
        }
    }
}
