//! Whether a directory tree is one iris may take a browser from: the P8-20 layout-trust rule (`iris::handoff::tree_problem`), applied to
//! an install root and to a build in Playwright's cache.
//!
//! A receipt and an exec bit prove nothing about WHO could write the tree: anyone who can write the install root (a shared
//! `XDG_DATA_HOME`, a world-writable parent) can lay down the pin's public receipt text and any executable. So a tree is trusted only when
//! every directory from `/` down to it, and every file and directory in it, belongs to this user or to root; no file is
//! world-writable; no directory is world-writable without the sticky bit (a sticky one lets nobody replace what is not theirs, which is
//! what `/tmp` is); the same holds for a group's write permission unless the group is this user's own private group, or root's
//! (`iris_os::account::is_private_group`: what cannot be looked up is shared), and a path with a POSIX access list is shared whatever the
//! group, because its group bits are only the list's mask; a directory that nobody else can pass (no search permission
//! for others, and none for its group unless that group is the private one) SHIELDS everything below it; and nothing inside the tree is a
//! symbolic link (the installer never makes one).
//!
//! A link above a tree is followed, and the directory it leads to is judged again where it really is, from `/`: a shield above a link says
//! nothing about the other ways to its target ([`judged_tree`], [`ancestors_problem`]).
//!
//! This judges the tree as it is NOW. It does not hash the binary: `install::installed_for_use` does, at the moment a native verb is about
//! to run it (P8-27), against the SHA-256 the receipt records.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use iris_os::account::{effective_uid, is_private_group};
use iris_os::files;

/// Why a path cannot be trusted: the path at fault, the sentence about it, and whether taking a write permission away would answer it
/// (an owner, a link or a file that cannot be read is not answered that way).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    pub path: PathBuf,
    pub why: String,
    pub write_bit: bool,
}

impl Problem {
    pub(crate) fn other(path: &Path, why: String) -> Problem {
        Problem { path: path.to_path_buf(), why, write_bit: false }
    }
}

/// What to say to do about a write permission that lets somebody else in.
pub(crate) const TAKE_WRITE_AWAY: &str = "`chmod g-w,o-w` that path";

/// What to do about `problem` when a build stands at `build` and `replace` says how to replace it.
///
/// The build always goes: iris hashes the browser binary at most and never the files it loads, so whoever could write to it, or above it,
/// may have changed them, and a corrected permission is not enough on its own. A directory above the build has to be put right first. When
/// a permission is not what is wrong up there (its owner, say), a new build in the same place would be refused too, so it goes elsewhere.
pub(crate) fn remedy(problem: &Problem, build: &Path, replace: &str) -> String {
    let inside = problem.path.starts_with(build) || fs::canonicalize(build).is_ok_and(|real| problem.path.starts_with(real));
    if inside {
        replace.to_string()
    } else if problem.write_bit {
        format!("{TAKE_WRITE_AWAY}, then {replace}")
    } else {
        format!("{ELSEWHERE} and run `iris browser install`")
    }
}

/// Where a build can go when the directories above this one cannot be trusted.
pub(crate) const ELSEWHERE: &str = "point XDG_DATA_HOME (or HOME) at a directory only you can write";

/// "Is this gid a group with nobody in it but the user iris runs as, or nobody but root?", asked of the account files once per gid.
/// Root's own group counts because root's ownership does: a system directory that is `root:root` and group-writable lets nobody new in.
#[must_use]
pub fn private_group_of_this_user() -> impl Fn(u32) -> bool {
    let uid = effective_uid();
    let known: RefCell<HashMap<u32, bool>> = RefCell::default();
    move |gid| *known.borrow_mut().entry(gid).or_insert_with(|| is_private_group(uid, gid) || is_private_group(0, gid))
}

/// Why the write bits of `path` let somebody else write it, or `None`. A sticky directory is allowed: nobody replaces what is not theirs.
/// `has_acl` answers whether the path carries an access list (`iris_os::files::has_access_acl`), and is asked only where it matters.
#[must_use]
pub fn write_problem(path: &Path, meta: &fs::Metadata, private: &dyn Fn(u32) -> bool, has_acl: &dyn Fn(&Path) -> bool) -> Option<String> {
    if meta.is_dir() && files::is_sticky(meta) {
        return None;
    }
    let unsticky = if meta.is_dir() { " and not sticky" } else { "" };
    if files::is_world_writable(meta) {
        return Some(format!("{} is writable by everyone{unsticky}", path.display()));
    }
    if files::is_group_writable(meta) && has_acl(path) {
        return Some(format!("{} carries an access list and is writable through its group bits{unsticky}, which are only the list's mask and so count as shared", path.display()));
    }
    if files::is_group_writable(meta) && !private(files::group_gid(meta)) {
        return Some(format!(
            "{} is writable by its group (gid {}){unsticky}, which has other members or could not be looked up",
            path.display(),
            files::group_gid(meta)
        ));
    }
    None
}

/// Does this directory keep everybody else out of what is below it?
#[must_use]
pub fn shields(path: &Path, meta: &fs::Metadata, private: &dyn Fn(u32) -> bool, has_acl: &dyn Fn(&Path) -> bool) -> bool {
    !files::is_searchable_by_others(meta) && (!files::is_searchable_by_group(meta) || (private(files::group_gid(meta)) && !has_acl(path)))
}

/// The first reason `dir` (and everything in it) cannot be trusted, or `None`.
#[must_use]
pub fn tree_problem(dir: &Path) -> Option<String> {
    tree_problem_with(dir, true)
}

/// [`tree_problem`], with the shielding rule switched off (`honour_shield == false`): a write bit is then a problem even below a
/// directory nobody else can reach. For a test, which cannot choose where its temporary directory is.
#[must_use]
pub fn tree_problem_with(dir: &Path, honour_shield: bool) -> Option<String> {
    tree_problem_judging(dir, honour_shield, &private_group_of_this_user())
}

/// [`tree_problem_with`] with the account question injected.
#[must_use]
pub fn tree_problem_judging(dir: &Path, honour_shield: bool, private: &dyn Fn(u32) -> bool) -> Option<String> {
    tree_problem_facts(dir, honour_shield, private, &files::has_access_acl)
}

/// [`tree_problem_judging`] with the access-list fact injected too.
#[must_use]
pub fn tree_problem_facts(dir: &Path, honour_shield: bool, private: &dyn Fn(u32) -> bool, has_acl: &dyn Fn(&Path) -> bool) -> Option<String> {
    tree_fault(dir, honour_shield, private, has_acl).map(|p| p.why)
}

fn tree_fault(dir: &Path, honour_shield: bool, private: &dyn Fn(u32) -> bool, has_acl: &dyn Fn(&Path) -> bool) -> Option<Problem> {
    let uid = effective_uid();
    let judge = |path: &Path, meta: &fs::Metadata, shielded: bool| -> Option<Problem> {
        if files::owner_uid(meta) != uid && files::owner_uid(meta) != 0 {
            return Some(Problem::other(path, format!("{} is owned by uid {}, not by this user (uid {uid}) or root", path.display(), files::owner_uid(meta))));
        }
        if shielded {
            return None;
        }
        write_problem(path, meta, private, has_acl).map(|why| Problem { path: path.to_path_buf(), why, write_bit: true })
    };
    // from `/` downward, so a shielding directory is known before what is under it is judged
    let mut chain: Vec<PathBuf> = dir.ancestors().map(Path::to_path_buf).collect();
    chain.reverse();
    let mut shielded = false;
    for d in &chain {
        let meta = match fs::metadata(d) {
            Ok(m) => m,
            Err(e) => return Some(Problem::other(d, format!("{} cannot be read ({e})", d.display()))),
        };
        if !meta.is_dir() {
            return Some(Problem::other(d, format!("{} is not a directory", d.display())));
        }
        if let Some(p) = judge(d, &meta, shielded) {
            return Some(p);
        }
        shielded = honour_shield && (shielded || shields(d, &meta, private, has_acl));
    }
    fn walk(at: &Path, shielded: bool, judge: &dyn Fn(&Path, &fs::Metadata, bool) -> Option<Problem>) -> Option<Problem> {
        let entries = match fs::read_dir(at) {
            Ok(e) => e,
            Err(e) => return Some(Problem::other(at, format!("{} cannot be listed ({e})", at.display()))),
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else { return Some(Problem::other(&path, format!("{} cannot be read", path.display()))) };
            if meta.file_type().is_symlink() {
                return Some(Problem::other(&path, format!("{} is a symbolic link, which an install never holds", path.display())));
            }
            if let Some(p) = judge(&path, &meta, shielded) {
                return Some(p);
            }
            if meta.is_dir() {
                if let Some(p) = walk(&path, shielded, judge) {
                    return Some(p);
                }
            } else if !meta.is_file() {
                return Some(Problem::other(&path, format!("{} is not a plain file", path.display())));
            }
        }
        None
    }
    walk(dir, shielded, &judge)
}

/// The first reason the directories that EXIST on the way down to `path` (which need not exist yet) cannot be trusted, or `None`: what an
/// install judges BEFORE it makes or writes anything, so it refuses up front instead of installing a tree it would then never accept.
#[must_use]
pub fn ancestors_problem(path: &Path, honour_shield: bool) -> Option<String> {
    ancestors_problem_judging(path, honour_shield, &private_group_of_this_user())
}

/// [`ancestors_problem`] with the account question injected.
#[must_use]
pub fn ancestors_problem_judging(path: &Path, honour_shield: bool, private: &dyn Fn(u32) -> bool) -> Option<String> {
    ancestors_problem_facts(path, honour_shield, private, &files::has_access_acl)
}

/// [`ancestors_problem_judging`] with the access-list fact injected too.
#[must_use]
pub fn ancestors_problem_facts(path: &Path, honour_shield: bool, private: &dyn Fn(u32) -> bool, has_acl: &dyn Fn(&Path) -> bool) -> Option<String> {
    ancestors_fault(path, honour_shield, private, has_acl).map(|p| p.why)
}

pub(crate) fn ancestors_fault(path: &Path, honour_shield: bool, private: &dyn Fn(u32) -> bool, has_acl: &dyn Fn(&Path) -> bool) -> Option<Problem> {
    if let Some(why) = chain_problem(path, honour_shield, private, has_acl) {
        return Some(why);
    }
    let deepest = path.ancestors().find(|a| fs::metadata(a).is_ok())?;
    match fs::canonicalize(deepest) {
        Ok(real) if real != deepest => chain_problem(&real, honour_shield, private, has_acl),
        Ok(_) => None,
        Err(e) => Some(Problem::other(deepest, format!("{} cannot be resolved ({e})", deepest.display()))),
    }
}

/// The tree at `dir`, judged both as it is written and where it really is, as the path to use it by: the directories on the way as `dir`
/// names them, then the resolved tree and every directory above it. A caller runs what is under the returned path and not under `dir`,
/// so what was judged is what is run.
///
/// # Errors
/// The first reason it cannot be trusted.
pub fn judged_tree(dir: &Path, honour_shield: bool) -> Result<PathBuf, Problem> {
    let private = private_group_of_this_user();
    if let Some(why) = ancestors_fault(dir, honour_shield, &private, &files::has_access_acl) {
        return Err(why);
    }
    let real = fs::canonicalize(dir).map_err(|e| Problem::other(dir, format!("{} cannot be resolved ({e})", dir.display())))?;
    match tree_fault(&real, honour_shield, &private, &files::has_access_acl) {
        Some(why) => Err(why),
        None => Ok(real),
    }
}

/// One walk from `/` down the directories of `path` that exist.
fn chain_problem(path: &Path, honour_shield: bool, private: &dyn Fn(u32) -> bool, has_acl: &dyn Fn(&Path) -> bool) -> Option<Problem> {
    let uid = effective_uid();
    let mut chain: Vec<PathBuf> = path.ancestors().map(Path::to_path_buf).collect();
    chain.reverse();
    let mut shielded = false;
    for d in &chain {
        let meta = match fs::metadata(d) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Some(Problem::other(d, format!("{} cannot be read ({e})", d.display()))),
        };
        if !meta.is_dir() {
            return Some(Problem::other(d, format!("{} is not a directory", d.display())));
        }
        if files::owner_uid(&meta) != uid && files::owner_uid(&meta) != 0 {
            return Some(Problem::other(d, format!("{} is owned by uid {}, not by this user (uid {uid}) or root", d.display(), files::owner_uid(&meta))));
        }
        if let Some(why) = (!shielded).then(|| write_problem(d, &meta, private, has_acl)).flatten() {
            return Some(Problem { path: d.clone(), why, write_bit: true });
        }
        shielded = honour_shield && (shielded || shields(d, &meta, private, has_acl));
    }
    None
}

#[cfg(test)]
mod remedy_tests {
    use super::{remedy, Problem};
    use std::path::Path;

    #[test]
    fn the_build_is_replaced_and_moved_when_what_is_above_it_cannot_be_put_right() {
        let build = Path::new("/no-such-place/browser/1");
        let say = |path: &str, write_bit: bool| remedy(&Problem { path: path.into(), why: String::new(), write_bit }, build, "replace it");
        assert_eq!(say("/no-such-place/browser/1/lib.so", true), "replace it");
        assert_eq!(say("/no-such-place/browser/1", false), "replace it");
        assert_eq!(say("/no-such-place", true), "`chmod g-w,o-w` that path, then replace it");
        let owner = say("/no-such-place", false);
        assert!(owner.contains("XDG_DATA_HOME") && !owner.contains("replace it") && !owner.contains("chmod"), "{owner}");
        // a neighbour whose name only starts the same is not inside
        assert!(say("/no-such-place/browser/10", true).starts_with("`chmod"));
    }
}
