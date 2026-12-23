//! Whether a directory tree is one iris may take a browser from: the P8-20 layout-trust rule (`iris::handoff::tree_problem`), applied to
//! an install root.
//!
//! A receipt and an exec bit prove nothing about WHO could write the tree: anyone who can write the install root (a shared
//! `XDG_DATA_HOME`, a world-writable parent) can lay down the pin's public receipt text and any executable. So a tree is trusted only when
//! every directory from `/` down to it, and every file and directory in it, belongs to this user or to root; no file is
//! world-writable; no directory is world-writable without the sticky bit (a sticky one lets nobody replace what is not theirs, which is
//! what `/tmp` is); a directory with no search permission for others SHIELDS everything below it (nobody else can reach it); and nothing
//! inside the tree is a symbolic link (the installer never makes one).
//!
//! This judges the tree as it is NOW. It does not hash the binary: `install::installed_for_use` does, at the moment a native verb is about
//! to run it (P8-27), against the SHA-256 the receipt records.

use std::fs;
use std::path::{Path, PathBuf};

#[cfg(unix)]
fn me() -> u32 {
    // SAFETY: `geteuid` takes no argument and cannot fail.
    unsafe { libc::geteuid() }
}

/// The first reason `dir` (and everything in it) cannot be trusted, or `None`.
#[cfg(unix)]
#[must_use]
pub fn tree_problem(dir: &Path) -> Option<String> {
    tree_problem_with(dir, true)
}

/// [`tree_problem`], with the shielding rule switched off (`honour_shield == false`): a world-writable bit is then a problem even below a
/// directory nobody else can reach. For a test, which cannot choose where its temporary directory is.
#[cfg(unix)]
#[must_use]
pub fn tree_problem_with(dir: &Path, honour_shield: bool) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let uid = me();
    let judge = |path: &Path, meta: &fs::Metadata, shielded: bool| -> Option<String> {
        if meta.uid() != uid && meta.uid() != 0 {
            return Some(format!("{} is owned by uid {}, not by this user (uid {uid}) or root", path.display(), meta.uid()));
        }
        let mode = meta.mode();
        if !shielded && mode & 0o002 != 0 && !(meta.is_dir() && mode & 0o1000 != 0) {
            return Some(format!("{} is writable by everyone{}", path.display(), if meta.is_dir() { " and not sticky" } else { "" }));
        }
        None
    };
    // from `/` downward, so a shielding directory is known before what is under it is judged
    let mut chain: Vec<PathBuf> = dir.ancestors().map(Path::to_path_buf).collect();
    chain.reverse();
    let mut shielded = false;
    for d in &chain {
        let meta = match fs::metadata(d) {
            Ok(m) => m,
            Err(e) => return Some(format!("{} cannot be read ({e})", d.display())),
        };
        if !meta.is_dir() {
            return Some(format!("{} is not a directory", d.display()));
        }
        if let Some(p) = judge(d, &meta, shielded) {
            return Some(p);
        }
        shielded = honour_shield && (shielded || meta.mode() & 0o001 == 0);
    }
    fn walk(at: &Path, shielded: bool, judge: &dyn Fn(&Path, &fs::Metadata, bool) -> Option<String>) -> Option<String> {
        let entries = match fs::read_dir(at) {
            Ok(e) => e,
            Err(e) => return Some(format!("{} cannot be listed ({e})", at.display())),
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else { return Some(format!("{} cannot be read", path.display())) };
            if meta.file_type().is_symlink() {
                return Some(format!("{} is a symbolic link, which an install never holds", path.display()));
            }
            if let Some(p) = judge(&path, &meta, shielded) {
                return Some(p);
            }
            if meta.is_dir() {
                if let Some(p) = walk(&path, shielded, judge) {
                    return Some(p);
                }
            } else if !meta.is_file() {
                return Some(format!("{} is not a plain file", path.display()));
            }
        }
        None
    }
    walk(dir, shielded, &judge)
}

/// The first reason the directories that EXIST on the way down to `path` (which need not exist yet) cannot be trusted, or `None`: what an
/// install judges BEFORE it makes or writes anything, so it refuses up front instead of installing a tree it would then never accept.
#[cfg(unix)]
#[must_use]
pub fn ancestors_problem(path: &Path, honour_shield: bool) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let uid = me();
    let mut chain: Vec<PathBuf> = path.ancestors().map(Path::to_path_buf).collect();
    chain.reverse();
    let mut shielded = false;
    for d in &chain {
        let meta = match fs::metadata(d) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Some(format!("{} cannot be read ({e})", d.display())),
        };
        if !meta.is_dir() {
            return Some(format!("{} is not a directory", d.display()));
        }
        if meta.uid() != uid && meta.uid() != 0 {
            return Some(format!("{} is owned by uid {}, not by this user (uid {uid}) or root", d.display(), meta.uid()));
        }
        let mode = meta.mode();
        if !shielded && mode & 0o002 != 0 && mode & 0o1000 == 0 {
            return Some(format!("{} is writable by everyone and not sticky", d.display()));
        }
        shielded = honour_shield && (shielded || mode & 0o001 == 0);
    }
    None
}

#[cfg(not(unix))]
#[must_use]
pub fn ancestors_problem(_path: &Path, _honour_shield: bool) -> Option<String> {
    None
}

#[cfg(not(unix))]
#[must_use]
pub fn tree_problem(_dir: &Path) -> Option<String> {
    None
}

#[cfg(not(unix))]
#[must_use]
pub fn tree_problem_with(_dir: &Path, _honour_shield: bool) -> Option<String> {
    None
}
