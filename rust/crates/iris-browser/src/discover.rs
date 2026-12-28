//! `paths.chrome_shell`: which browser binary iris would run, decided before any call and never after a failure (invariant I-2).
//!
//! The order of [`Mode::PythonParity`], and the only one until the switch, is `iris/paths.py`'s `chrome_shell()` exactly, because every verb that
//! runs a browser is still the frozen Python and doctor must judge the binary those verbs will run:
//!
//! 1. `IRIS_CHROME`, when set and non-empty: the explicit override a human or a test chose (C-28). It names a binary iris runs
//!    as it is, is NOT hash-checked, and when the path cannot be seen discovery says so and stops: an override that points at
//!    nothing is never quietly replaced by another browser.
//! 2. Linux only, and only until Q-9 is decided: the `chrome-headless-shell` Playwright keeps in `~/.cache/ms-playwright`, where
//!    the frozen Python has always looked (the last by string order). It has no receipt and iris holds no hash for it, so it is judged by
//!    the layout-trust rule alone (`trust`): the build's whole directory and every directory above it. One that fails is
//!    [`Discovery::InstalledRefused`], which names the path, and no other build is tried.
//!
//! THE BUILD `iris browser install` PUT DOWN IS A CANDIDATE ONLY IN [`Mode::Installed`] (P8-27). `paths.py` never looks in iris's data
//! directory, so while ANY verb that runs a browser is still the frozen Python a doctor that counted the install would say `ready` about a
//! browser that verb refuses (and, with Playwright's browser present, would probe one binary while the verbs ran another). The front derives
//! the mode from its routing table (`iris::route::Table::browser_discovery`): `Mode::PythonParity` until every browser verb is answered whole
//! by Rust, then `Mode::Installed` for doctor and every native verb TOGETHER, so the two can never disagree. In installed mode the binary is
//! hashed against its install receipt at the moment of use (`install::installed_for_use`), and a tree that is there and unusable is
//! [`Discovery::InstalledRefused`], never skipped for another browser.
//!
//! The full ms-playwright chromium, a distro `chromium` and a `google-chrome` on `PATH` are never candidates: that is a different
//! binary kind, and measured to hang on this box (CLAUDE.md invariant 2).

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use iris_state::dirs::{self, Env, Platform};

use crate::pin::{Os, Target};

pub const IRIS_CHROME_ENV: &str = "IRIS_CHROME";

/// Where a found browser came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Override,
    /// The build `iris browser install` put down, hashed against its receipt at the moment of use (P8-27).
    Installed,
    PlaywrightCache,
}

/// Which browser verbs discovery serves.
///
/// [`Mode::PythonParity`] is `paths.chrome_shell()` exactly (the build `iris browser install` puts down is not a candidate): the mode
/// while ANY verb that runs a browser is still the frozen Python, because that verb never looks in iris's data directory and a doctor
/// that counted the install would say `ready` about a browser the verb refuses. [`Mode::Installed`] is the order every native browser
/// verb and doctor use together once no Python verb runs a browser (the switch is one function, `iris::route::Table::browser_discovery`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    PythonParity,
    Installed,
}

/// What discovery says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Discovery {
    /// A path iris would run. `path` is the text to show; `exec` is the bytes to run, which differ only for an override that is
    /// not UTF-8.
    Found { path: String, exec: std::ffi::OsString, source: Source },
    /// `IRIS_CHROME` is set and names nothing iris can see. The value is the override as given (bytes that are not UTF-8 are
    /// shown as `?`, one per byte, as the Python's `_printable` shows a surrogate).
    OverrideMissing { value: String },
    /// No browser: nothing installed, no override.
    Absent,
    /// A browser IS there and iris will not run it: an installed build ([`Mode::Installed`]) whose tree is incomplete or untrusted or whose
    /// binary no longer hashes to its receipt, or a build in Playwright's cache whose tree is untrusted. Never replaced by another
    /// browser: the caller reports it and stops.
    InstalledRefused { reason: String },
}

impl Discovery {
    /// `paths.chrome_shell()`'s value: a path, or `None`.
    #[must_use]
    pub fn path(&self) -> Option<&str> {
        match self {
            Discovery::Found { path, .. } => Some(path),
            _ => None,
        }
    }
}

/// `text.encode("utf-8", "replace").decode("utf-8")` of a value read through surrogateescape: each byte that is not part of a valid
/// UTF-8 sequence becomes `?`.
#[must_use]
pub fn py_printable_bytes(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut rest = bytes;
    loop {
        match std::str::from_utf8(rest) {
            Ok(s) => {
                out.push_str(s);
                return out;
            }
            Err(e) => {
                let (good, bad) = rest.split_at(e.valid_up_to());
                out.push_str(std::str::from_utf8(good).unwrap_or(""));
                let skip = e.error_len().unwrap_or(bad.len());
                for _ in 0..skip {
                    out.push('?');
                }
                rest = &bad[skip..];
            }
        }
    }
}

/// The install root: `<data dir>/browser`.
pub fn install_root(platform: Platform, env: &dyn Env) -> Result<PathBuf, dirs::DirsError> {
    Ok(PathBuf::from(dirs::data_dir(platform, env)?).join("browser"))
}

/// The key Python sorts a path component by: its characters by code point, a byte that is not UTF-8 as the lone surrogate
/// `surrogateescape` makes of it (U+DC00 + byte), which sorts above every character below U+E000.
fn py_sort_key(bytes: &[u8]) -> Vec<u32> {
    let mut out = Vec::new();
    let mut rest = bytes;
    loop {
        match std::str::from_utf8(rest) {
            Ok(s) => {
                out.extend(s.chars().map(|c| c as u32));
                return out;
            }
            Err(e) => {
                let (good, bad) = rest.split_at(e.valid_up_to());
                out.extend(std::str::from_utf8(good).unwrap_or("").chars().map(|c| c as u32));
                let skip = e.error_len().unwrap_or(bad.len());
                out.extend(bad[..skip].iter().map(|&b| 0xDC00 + u32::from(b)));
                rest = &bad[skip..];
            }
        }
    }
}

/// `glob.glob(os.path.expanduser("~/.cache/ms-playwright/chromium_headless_shell-*/chrome-headless-shell-linux64/chrome-headless-shell"))`
/// and its last hit by Python's string order, exactly:
///
/// * `expanduser("~")` is `HOME` with its trailing slashes stripped (`HOME=/` and `HOME=` give the empty string, so the pattern becomes
///   `/.cache/...`, the ROOT's, never the current directory's), or the password database's home when `HOME` is unset, or, when that
///   fails too, `~` left as it is (a directory of that name under the current directory, which is what the Python then globs);
/// * a directory name is matched and ordered as the Python holds it (`str` with surrogateescape), so a name that is not UTF-8 is a
///   candidate and sorts where its surrogates put it.
///
/// Returns the build's directory and the binary in it.
fn playwright_shell(env: &dyn Env) -> Option<(PathBuf, std::ffi::OsString)> {
    let base = dirs::home(env).unwrap_or_else(|_| "~".to_string());
    let cache = PathBuf::from(iris_os::path::separated(&base, ".cache/ms-playwright"));
    let mut hits: Vec<(Vec<u32>, PathBuf, std::ffi::OsString)> = Vec::new();
    for entry in std::fs::read_dir(&cache).ok()?.flatten() {
        let name = entry.file_name();
        if !name.as_encoded_bytes().starts_with(b"chromium_headless_shell-") {
            continue;
        }
        let candidate = cache.join(&name).join("chrome-headless-shell-linux64").join("chrome-headless-shell");
        // glob returns a path that exists (`lexists`)
        if std::fs::symlink_metadata(&candidate).is_ok() {
            hits.push((py_sort_key(name.as_encoded_bytes()), cache.join(&name), candidate.into_os_string()));
        }
    }
    hits.sort_by(|a, b| a.0.cmp(&b.0));
    hits.pop().map(|(_, dir, path)| (dir, path))
}

/// The build Playwright keeps, judged before it may be run (`trust::judged_tree`). What runs is the resolved path, so the path that was
/// judged is the path that is executed.
fn playwright_build(dir: &Path, candidate: std::ffi::OsString) -> Discovery {
    let judged = crate::trust::judged_tree(dir, true).map(|real| real.join("chrome-headless-shell-linux64").join("chrome-headless-shell"));
    match judged {
        Ok(exec) => Discovery::Found { path: lossy_os(&candidate), exec: exec.into_os_string(), source: Source::PlaywrightCache },
        Err(problem) => {
            // a build somebody else could write may already be changed and iris holds no hash for it, so the advice is to replace it,
            // never to correct its permissions and go on; a directory above it is not part of it, and is corrected first
            let build = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
            let first = if problem.write_bit && !problem.path.starts_with(&build) { format!("{}, then ", crate::trust::TAKE_WRITE_AWAY) } else { String::new() };
            Discovery::InstalledRefused {
                // the path and what is wrong with it come first: a door that shortens a long sentence keeps them
                reason: format!(
                    "Playwright's browser is not trusted: {} (iris will not run it: {first}delete the build at {} and download it again, or run `iris browser install`, or set IRIS_CHROME)",
                    problem.why,
                    lossy_os(build.as_os_str())
                ),
            }
        }
    }
}

/// Which browser iris runs. `override_value` is `IRIS_CHROME` read by the caller as raw bytes (`None` when unset); an empty
/// value counts as unset, as the Python's `if override:` does.
pub fn discover(override_value: Option<&OsStr>, env: &dyn Env, target: Target) -> Discovery {
    discover_with(Mode::PythonParity, override_value, env, target)
}

/// [`discover`] for a [`Mode`]. In [`Mode::Installed`] the order is: `IRIS_CHROME`; the installed build, whose binary is hashed against
/// its install receipt NOW (a tree that exists and is not usable is [`Discovery::InstalledRefused`], never skipped); then, on Linux until
/// Q-9, Playwright's shell.
pub fn discover_with(mode: Mode, override_value: Option<&OsStr>, env: &dyn Env, target: Target) -> Discovery {
    if let Some(value) = override_value.filter(|v| !v.is_empty()) {
        return if Path::new(value).exists() {
            Discovery::Found { path: lossy_path(value), exec: value.to_os_string(), source: Source::Override }
        } else {
            Discovery::OverrideMissing { value: shown(value) }
        };
    }
    if mode == Mode::Installed {
        if let (Ok(build), Ok(root)) = (crate::pin::build_for(target), install_root(Platform::current(), env)) {
            match crate::install::installed_for_use(&root, crate::pin::CHROME_VERSION, build) {
                crate::install::Use::Ready(exec) => return Discovery::Found { path: lossy_os(exec.as_os_str()), exec: exec.into_os_string(), source: Source::Installed },
                crate::install::Use::Refused(reason) => return Discovery::InstalledRefused { reason },
                crate::install::Use::NotInstalled => {}
            }
        }
    }
    if target.os == Os::Linux {
        if let Some((dir, candidate)) = playwright_shell(env) {
            return playwright_build(&dir, candidate);
        }
    }
    Discovery::Absent
}

/// The decision again, for the moment before `exe` is run: a launch may have waited minutes for a browser slot since discovery judged the
/// binary. `Ok` only when discovery, asked now, still names this very file (an installed build is hashed again).
///
/// # Errors
/// The sentence that says why nothing is to be run.
pub fn recheck(mode: Mode, override_value: Option<&OsStr>, env: &dyn Env, target: Target, exe: &Path) -> Result<(), String> {
    const WHEN: &str = "checked again just before the launch";
    match discover_with(mode, override_value, env, target) {
        Discovery::Found { exec, .. } if Path::new(&exec) == exe => Ok(()),
        Discovery::InstalledRefused { reason } => Err(format!("{WHEN}: {reason}")),
        _ => Err(format!("{WHEN}: {} is no longer the browser iris would run, so no browser was started", shown(exe.as_os_str()))),
    }
}

/// The text to show for a path as the Python's `_printable` shows it.
#[must_use]
pub fn lossy_os(value: &OsStr) -> String {
    shown(value)
}

fn shown(value: &OsStr) -> String {
    py_printable_bytes(value.as_encoded_bytes())
}

fn lossy_path(value: &OsStr) -> String {
    shown(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_byte_that_is_not_utf8_prints_as_a_question_mark_each() {
        assert_eq!(py_printable_bytes(b"/a/b"), "/a/b");
        assert_eq!(py_printable_bytes(b"/a\xff/b"), "/a?/b");
        assert_eq!(py_printable_bytes(b"/a\xe2\x82/b"), "/a??/b");
    }
}
