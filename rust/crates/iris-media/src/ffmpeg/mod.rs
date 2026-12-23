//! The optional `ffmpeg` adapter (P8-48; the frozen `iris/ffmpeg.py`). DETECTED by capability, never required, never on a verdict path.
//!
//! THIS IS THE ONLY MODULE THAT RUNS `ffmpeg` (SPEC I-9, held by `rust/crates/iris/tests/ffmpeg_scope.rs`): the one place the binary's name is read from the environment, the one place a child is
//! started for it. iris authors no encoder or muxer, in any language: every video frame is still encoded by Chrome, and this module only re-arranges what Chrome wrote (`remux`) or transcodes a
//! SUPPLIED audio track (`aac`, `loudnorm`).
//!
//! * [`argv`]: the fixed templates, the closed demuxer enum and `build_argv` (`TEMPLATES`, `_checked_path`, `build_argv`, `argv_shape`, `_sniff`). Nothing a caller supplies reaches an argv except
//!   [`argv::Demuxer`], a closed enum; the paths are the PRIVATE names iris chose.
//! * [`child`]: the bounded child (`_run`, `_env`, `_limits`, `_killpg`, `_slurp`), on `iris_proc::supervise::Spec::tool`: a direct `execve`, its own session, a file-size cap, a wall-clock bound, a
//!   log bound, and the whole group taken down while the leader is unreaped.
//! * [`detect`]: `locate` (an `IRIS_FFMPEG` override or a PATH search that skips what it must and says so), `parse_listing`, `decide`, `probe`, `detect` and `public`.
//!
//! * [`pipeline`] (stage 2): one use, start to finish, in the frozen order of checks (`_judge_input`, `_stage_input`, `_pipeline`, `_run_use`, `_check_output`, `remux`): the input read once through one
//!   no-follow descriptor and staged into a private directory, the child, the checked output, the film claimed with a write that never replaces (D-20) and its sidecar. `iris media remux` is its first caller
//!   (`iris/src/media_cli.rs`); `doctor --media` (stage 3, `crate::doctor_media`, which reads only `detect` and `public`) and `cut --audio-normalize` (stage 4, `crate::cut::front`, which runs `loudnorm`) are the other two users.

pub mod argv;
pub mod child;
pub mod detect;
pub mod pipeline;

/// The one override: an ABSOLUTE path to an executable file, else the PATH is searched for `ffmpeg` (`ENV`).
pub const ENV: &str = "IRIS_FFMPEG";

/// The closed use list (the research card's C11). Not extended without a row, a test and a security pass. There is NO video re-encode, no `faststart` and no generic passthrough.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Use {
    Remux,
    Loudnorm,
    Aac,
}

impl Use {
    /// `USES`, in the Python's order.
    pub const ALL: [Use; 3] = [Use::Remux, Use::Loudnorm, Use::Aac];

    /// The name a result and a sidecar carry.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Use::Remux => "remux",
            Use::Loudnorm => "loudnorm",
            Use::Aac => "aac",
        }
    }

    /// The use a name says, or `None` for anything not on the closed list.
    #[must_use]
    pub fn parse(name: &str) -> Option<Use> {
        Use::ALL.into_iter().find(|u| u.name() == name)
    }
}

/// Every bound on a run, with the frozen module's defaults. The Python reads its constants at CALL time so a test can lower them; here a test builds a `Bounds` and passes it, and a conformance
/// build reads `ffmpeg.USE_TIMEOUT` through `iris_ritual::seam` ([`Bounds::current`]).
#[derive(Clone, Debug, PartialEq)]
pub struct Bounds {
    /// `PROBE_TIMEOUT`: per `-version` or list command, seconds.
    pub probe_timeout_s: f64,
    /// `USE_TIMEOUT`: a remux of a 256 MiB take is seconds; this is a bound, not a budget.
    pub use_timeout_s: f64,
    /// `TIMEOUT_MAX`.
    pub timeout_max_s: f64,
    /// `MAX_INPUT_BYTES`.
    pub max_input_bytes: u64,
    /// `OUTPUT_SLACK_BYTES`.
    pub output_slack_bytes: u64,
    /// `LISTING_CAP`: stdout kept from a `-demuxers`-style command.
    pub listing_cap: u64,
    /// `LOG_CAP`: stderr (or any log) allowed before the child is killed.
    pub log_cap: u64,
    /// `REASON_LIMIT`: what of a child's stderr reaches a sentence.
    pub reason_limit: usize,
    /// `MAX_NAMES`: names read from one listing (the real ones are a few hundred).
    pub max_names: usize,
    /// `RLIMIT_DATA` of the child, bytes (D-20a, P8-48: the frozen Python sets none). 1.5 GiB (1536 MiB), the owner's ruling of 2026-12-13, over 768 MiB (the first value). MEASURED against the real static
    /// ffmpeg 7.0.2 (peak private writable memory, `VmData`, every run with the caps of this module on): a probe 27 MiB, a remux of a 250 MB film 47 MiB, an `aac` encode of 1398 s of stereo 48 kHz
    /// 78 MiB, `loudnorm` of 1398 s of stereo 48 kHz 259 MiB (the longest the decoded cap allows), `loudnorm` of EIGHT channels (which the audio caps admit) 702 MiB for a wav, and 900 to 1000 MiB for
    /// an 8-channel 48 kHz Vorbis file of 40 s, which 768 MiB refused. No value lets that file through and also stops the crafted 955-byte mp4 (929 to 962 MiB for 20 million declared samples in two
    /// tracks), so the limit is a bound and not a detector: the crafted film's use grows with the sample count it declares, and a larger count still hits this limit. What a limit takes from a remux
    /// (a track whose index ffmpeg cannot build) is caught by `pipeline::lost_samples`; `loudnorm` and `aac` end by their own allocation error (docs/gotchas, D-20a).
    pub data_bytes: u64,
}

impl Bounds {
    /// [`Bounds::default`], with what a conformance build was handed (`ffmpeg.USE_TIMEOUT`, the one forced constant of the case `st-cli-remux-ffmpeg-runs-past-its-bound`, read through
    /// `iris_ritual::seam::constant`). A release build has no such door: the seam answers `None` there and this IS the default.
    #[must_use]
    pub fn current() -> Bounds {
        let mut bounds = Bounds::default();
        if let Some(seconds) = iris_ritual::seam::constant("ffmpeg", "USE_TIMEOUT").and_then(|v| v.trim().parse::<f64>().ok()).filter(|v| v.is_finite()) {
            bounds.use_timeout_s = seconds;
        }
        bounds
    }
}

impl Default for Bounds {
    fn default() -> Bounds {
        Bounds {
            probe_timeout_s: 10.0,
            use_timeout_s: 300.0,
            timeout_max_s: 3600.0,
            max_input_bytes: 256 * 1024 * 1024,
            output_slack_bytes: 64 * 1024 * 1024,
            listing_cap: 8 * 1024 * 1024,
            log_cap: 1024 * 1024,
            reason_limit: 600,
            max_names: 5000,
            data_bytes: 1536 * 1024 * 1024,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_use_list_is_closed_and_in_the_pythons_order() {
        assert_eq!(Use::ALL.map(Use::name), ["remux", "loudnorm", "aac"]);
        for u in Use::ALL {
            assert_eq!(Use::parse(u.name()), Some(u));
        }
        for bad in ["", "Remux", "faststart", "x264", "remux ", "copy"] {
            assert_eq!(Use::parse(bad), None, "{bad:?}");
        }
    }
}
