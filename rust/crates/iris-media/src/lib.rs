//! `iris-media`: post-production of a take (SPEC crate table, P8-47).
//!
//! The crate for what is made FROM a recording and never decides a verdict: `cut` (this row), then `audio_in`, `ffmpeg` and `media remux` (P8-47 stages 2 and 5, P8-48). No verdict crate depends on it (I-8,
//! `rust/crates/iris/tests/dependency_graph.rs`), and it authors no encoder, muxer or codec (I-9): a film is encoded and muxed by Chrome, a GIF by the vendored `gifenc` page script, and this crate only
//! plans what Chrome is asked to draw and reads what it wrote. It depends on workspace crates only (`iris-verdict`, `iris-script`, `iris-ritual`), so it adds nothing to `Cargo.lock`.
//!
//! * [`cut`]: the planner of `iris cut` (stage 1, pure): [`cut::plan::plan`] and everything it carries; (stage 2) the front door, every answer the cut gives before a browser exists
//!   (its `front` module) and the run-time read of the vendored GIF encoder (its `vendor` module, the one that names it); and (stage 3) the Chrome pass of an mp4, the cut's own
//!   network-blackholed browser and the sidecar (`chrome`, `finish`, `run`);
//! * [`audio_in`]: the caller-supplied audio file `--audio` muxes, judged by its own first bytes before a browser exists (stage 2);
//! * [`ffmpeg`] (P8-48): the optional `ffmpeg` adapter, the only code that names or runs it: its closed argv templates, its detection by capability, its bounded supervised child (stage 1), and one use start to finish, `iris media remux`'s pipeline (stage 2);
//! * [`doctor_media`] (P8-48 stage 3): `iris doctor --media`, WebCodecs and the codecs the browser reports (a scratch browser, network-blackholed, D-20) and ffmpeg by capability, CLI only;
//! * [`pyos`]: what CPython says about an `OSError` and `os.path.abspath`, as far as the cut prints it.

pub mod audio_in;
pub mod cut;
pub mod doctor_media;
pub mod ffmpeg;
pub mod pyos;
