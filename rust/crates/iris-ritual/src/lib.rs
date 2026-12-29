//! `iris-ritual`: the engine behind the iris verbs.
//!
//! It holds the verify run (the target and host policy applied, the preflight, the resolver rule, the contained cold launch, navigation, the
//! settle sampler and the arms that judge the page), the observe, act and check verbs, sweep, prove, learn and baseline, flows, the recorder
//! and the live take, and the lifecycle of dev servers and sessions. The policy itself lives in `iris-session`.
//!
//! * [`pyurl`]: `urllib.parse.urlparse` as the preflight and the resolver rule read a target;
//! * [`preflight`]: is the target answering (`unreachable`, `fail:status`);
//! * [`plan`]: `--host-resolver-rules`, built once, reported as built;
//! * [`result`]: the full-shaped results every early answer carries;
//! * [`oneshot`]: the driver, in the frozen Python's order.
//! * [`uploads`] (P8-38): the upload door (`iris/uploads.py`): the root, the deny list, every path judged before `DOM.setFileInputFiles`, the private copy, the read-back.
//! * [`popups`], [`tabs`], [`downloads`], [`downloads_fs`]: the popups a step opened, the tab verbs over a `keep_tabs` session, and the opt-in download save with its
//!   descriptor-based file door (P8-37); `act::hooks::RealHooks` is the `StepHooks` over them.

pub mod act;
pub mod assets;
pub mod after;
pub mod ax;
pub mod baseline;
pub mod batch;
pub mod canvas;
pub mod check;
pub mod checks;
pub mod clipping;
pub mod closed;
pub mod console;
pub mod consts;
pub mod contrast;
pub mod dialogs;
pub mod direction;
pub mod downloads;
pub mod downloads_fs;
pub mod popups;
pub mod emulation;
pub mod film_take;
pub mod film_timeline;
pub mod filmstrip;
pub mod flow;
pub mod frame_reads;
pub mod frames;
pub mod graduation;
pub mod hover;
pub mod identity;
pub mod instance;
pub mod idna;
pub mod keyboard;
pub mod learn;
pub mod live_film;
pub mod live_pump;
pub mod live_registry;
pub mod live_shield;
pub mod live_take;
pub mod live_timeline;
pub mod listing;
pub mod locators;
pub mod marks;
pub mod look;
pub mod measure;
pub mod observe;
pub mod motion;
pub mod moved;
pub mod mp4;
mod nameprep_tables;
pub mod netwatch;
pub mod oneshot;
pub mod pagejs;
pub mod plan;
pub mod preflight;
pub mod presence;
pub mod proof;
pub mod prove;
pub mod pynum;
pub mod pyurl;
pub mod rational;
pub mod recorder;
pub mod regions;
pub mod relay;
pub mod stills;
pub mod take;
pub mod take_login;
pub mod take_shield;
pub mod recurrence;
pub mod reads;
pub mod readings;
pub mod ready;
pub mod refsdiff;
pub mod reach;
pub mod result;
pub mod sandbox;
pub mod scripts;
pub mod seam;
pub mod sandbox_pin;
pub mod sandbox_trust;
pub mod servers;
pub mod signin;
pub mod sessions;
pub mod settle;
pub mod stability;
pub mod tabs;
pub mod timeline_film;
pub mod timeline_schema;
pub mod unicode_lnm;
pub mod uploads;
pub mod wait;
pub mod spool;
pub mod write_take;
pub mod status;
pub mod sweep;
pub mod tls;
pub mod verify;
pub mod vtt;
pub mod visual;
