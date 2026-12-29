//! The processes that carry a FOLDER iris made (an app instance's, `iris_ritual::instance`): a variable of their environment points into it, or a
//! `--switch=<folder>/...` argument does. This is how a background service that detached from the app iris launched, and outlived it, is still found.
//!
//! It is not a search by name. The folder's name is random and this run's own, so what matches was handed it by iris or by something iris started; a
//! stranger's process, a second copy of the same app included, cannot. It reads only this user's processes and signals nothing: the caller pins each pid,
//! asks [`names`] again and signals through the pidfd.

use std::fs;
use std::os::unix::fs::MetadataExt;

use super::snapshot;

/// Does `pid` carry `root`: the folder itself or a path below it, never a longer name with the same prefix?
#[must_use]
pub fn names(pid: u32, root: &str) -> bool {
    let inside = |value: &[u8]| value.strip_prefix(root.as_bytes()).is_some_and(|rest| rest.is_empty() || rest.first() == Some(&b'/'));
    let entry = |part: &[u8]| part.iter().position(|b| *b == b'=').is_some_and(|at| inside(&part[at + 1..]));
    let environment = fs::read(format!("/proc/{pid}/environ")).unwrap_or_default();
    if environment.split(|b| *b == 0).any(entry) {
        return true;
    }
    // Chromium's helpers overwrite their environment block; their switches name the profile folder
    let line = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    line.split(|b| *b == 0).any(|arg| arg.starts_with(b"--") && entry(arg))
}

/// The live processes of this user that carry `root`, this one excepted.
#[must_use]
pub fn naming(root: &str) -> Vec<u32> {
    let me = std::process::id();
    let mine = snapshot::own_uid();
    let Ok(entries) = fs::read_dir("/proc") else { return Vec::new() };
    entries
        .flatten()
        .filter_map(|e| {
            let pid: u32 = e.file_name().to_str()?.parse().ok()?;
            (pid > 1 && pid != me && e.metadata().ok().map(|m| m.uid()) == mine).then_some(pid)
        })
        .filter(|pid| names(*pid, root))
        .collect()
}
