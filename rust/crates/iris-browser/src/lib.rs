//! `iris-browser`: the one browser iris runs (SPEC D-6, I-2, P8-21).
//!
//! * [`pin`]: the Chrome for Testing build pinned per platform, and the SHA-256 compiled into the binary;
//! * [`fetch`]: one HTTPS GET with no redirect, no encoding and bounded waits;
//! * [`zip`] and [`extract`]: the archive reader and the contained extraction (no traversal, no link, no device, caps counted on
//!   bytes actually produced);
//! * [`install`]: download, verify, extract, rename into place, or install nothing;
//! * [`discover`]: which binary iris runs (`IRIS_CHROME`, else the pinned install, else, on Linux until Q-9, Playwright's shell);
//! * [`probe`]: `--version`, which proves the binary runs and writes nothing.
//!
//! This is the one crate that fetches code from the network and puts it on disk to be executed. It executes none of it itself.

pub mod discover;
pub mod extract;
pub mod fetch;
pub mod install;
pub mod pin;
pub mod probe;
pub mod trust;
pub mod zip;
