//! Handing an invocation to the frozen Python, unchanged.
//!
//! On Unix the front EXECS the Python's `bin/iris`: the process is replaced, so argv, stdin, the environment, every open
//! descriptor, the pid (an `iris mcp` server is signalled by pid), the exit code, stdout and stderr are the Python's own,
//! byte for byte, with nothing in between to buffer, reorder or translate. The front adds nothing and removes nothing:
//! the environment it was given is the environment the Python gets. Where there is no `exec` (Windows) it spawns and
//! returns the child's exit code, which a later row of the Windows stage owns and proves.
//!
//! The Python is found by LAYOUT: the nearest directory above the running binary that holds both `bin/iris` and
//! `iris/cli.py`, whose `bin/iris` is not this binary, and that is TRUSTED: the walk goes up to `/`, so a binary under a directory
//! anyone can write into (`/tmp`) could otherwise exec a `bin/iris` somebody planted in a parent. A candidate is refused unless the
//! `bin/iris`, the `iris/cli.py` beside it and every directory from there up to `/` belong to this user or to root, no file there is
//! world-writable, and no directory is world-writable without the sticky bit (a sticky one lets nobody replace what is not theirs, which
//! is what `/tmp` is; a directory nobody else can pass shields everything below it). Group write is the same question as world write
//! unless the group is this user's own private group, or root's (`iris_browser::trust`, whose rule this is); a checkout on a world-writable mount,
//! such as a Windows drive under WSL, is refused by name and the human moves it. A conformance build also honours `IRIS_FRONT_PYTHON` (a path to a
//! `bin/iris`), so the harness can point a binary built anywhere (and a copy of the install tree a case edits) at its Python.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use iris_browser::trust;
use iris_os::{account, files};

/// How the front runs the Python. The real one execs; a test's records what it was asked.
pub trait PythonLauncher {
    /// Find the Python and check it can run. An error is a message and nothing has been stamped or started.
    fn prepare(&mut self) -> Result<(), String>;
    /// Run it with `args` (argv without the program name). On Unix a success never returns.
    fn launch(&mut self, args: &[OsString]) -> Launch;
}

#[derive(Debug, PartialEq, Eq)]
pub enum Launch {
    /// The child ran and exited with this code (a platform without `exec`, or a test's launcher).
    Exited(i32),
    /// It could not be started.
    Failed(String),
}

fn current_uid() -> u32 {
    account::effective_uid()
}

/// Why `path` (a file or a directory) cannot be trusted as part of the place the Python runs from, or `None`. `uid` is the user
/// the front runs as; root's ownership is trusted too (a system install). `shielded` says a directory above this one keeps everybody else
/// out of what is below it, so a write bit down there lets nobody in (on one box the checkouts' parent is 0777 under a 0750 home).
fn untrusted(path: &Path, uid: u32, directory: bool, shielded: bool, private: &dyn Fn(u32) -> bool) -> (Option<String>, bool) {
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) => return (Some(format!("{} cannot be read ({e})", path.display())), shielded),
    };
    if directory != meta.is_dir() {
        return (Some(format!("{} is not a {}", path.display(), if directory { "directory" } else { "regular file" })), shielded);
    }
    let owner = files::owner_uid(&meta);
    if owner != uid && owner != 0 {
        return (Some(format!("{} is owned by uid {owner}, not by this user (uid {uid}) or root", path.display())), shielded);
    }
    // the list is asked of what `metadata` judged: the far end of a link, not the link
    let has_acl = |p: &Path| files::has_access_acl(&std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()));
    if let Some(why) = (!shielded).then(|| trust::write_problem(path, &meta, private, &has_acl)).flatten() {
        return (Some(why), shielded);
    }
    (None, shielded || (directory && trust::shields(path, &meta, private, &has_acl)))
}

/// The first reason the install tree rooted at `dir` (holding `bin/iris` and `iris/cli.py`) cannot be trusted, or `None`. Directories
/// are judged from `/` downward, so a shielding directory is known before what is under it is judged.
fn tree_problem(dir: &Path, uid: u32, private: &dyn Fn(u32) -> bool) -> Option<String> {
    let mut chain: Vec<PathBuf> = dir.join("bin").ancestors().map(Path::to_path_buf).collect();
    chain.reverse();
    let mut shielded = false;
    for d in &chain {
        let (problem, now) = untrusted(d, uid, true, shielded, private);
        if problem.is_some() {
            return problem;
        }
        shielded = now;
    }
    untrusted(&dir.join("bin").join("iris"), uid, false, shielded, private).0
        .or_else(|| untrusted(&dir.join("iris").join("cli.py"), uid, false, shielded, private).0)
        .or_else(|| untrusted(&dir.join("iris"), uid, true, shielded, private).0)
}

/// The nearest TRUSTED `bin/iris` above `exe` that sits beside `iris/cli.py` and is not `exe` itself, judged as `uid`. When there is
/// none the error says why: the first candidate refused and the reason, or that no candidate exists.
pub fn locate_with(exe: &Path, uid: u32) -> Result<PathBuf, String> {
    locate_judging(exe, uid, &trust::private_group_of_this_user())
}

/// [`locate_with`] with the account question injected.
fn locate_judging(exe: &Path, uid: u32, private: &dyn Fn(u32) -> bool) -> Result<PathBuf, String> {
    let exe = std::fs::canonicalize(exe).map_err(|e| format!("iris: cannot read this binary's own path: {e}"))?;
    let mut refused: Option<String> = None;
    for dir in exe.ancestors().skip(1) {
        let candidate = dir.join("bin").join("iris");
        if !(candidate.is_file() && dir.join("iris").join("cli.py").is_file()) || std::fs::canonicalize(&candidate).ok().as_deref() == Some(&exe) {
            continue;
        }
        let Ok(real_dir) = std::fs::canonicalize(dir) else { continue };
        match tree_problem(&real_dir, uid, private) {
            None => return Ok(candidate),
            Some(why) => {
                refused.get_or_insert_with(|| format!("iris: refusing the Python fallback at {}: {why}", candidate.display()));
            }
        }
    }
    Err(refused.unwrap_or_else(|| "iris: cannot find the Python fallback: no directory above this binary holds bin/iris beside iris/cli.py".to_string()))
}

/// [`locate_with`] as the user this process runs as.
pub fn locate_from(exe: &Path) -> Result<PathBuf, String> {
    locate_with(exe, current_uid())
}

fn is_executable(path: &Path) -> bool {
    std::fs::metadata(path).map(|m| m.is_file() && files::is_executable_by_anyone(&m)).unwrap_or(false)
}

/// The launcher the binary uses.
pub struct RealPython {
    /// `IRIS_FRONT_PYTHON`, read only by a conformance build.
    pub override_path: Option<PathBuf>,
    resolved: Option<PathBuf>,
}

impl RealPython {
    #[must_use]
    pub fn new(override_path: Option<PathBuf>) -> RealPython {
        RealPython { override_path, resolved: None }
    }
}

impl RealPython {
    /// The frozen Python once [`PythonLauncher::prepare`] found it (the MCP server runs it as a child for a verb it does not answer, P8-40).
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        self.resolved.as_deref()
    }
}

impl PythonLauncher for RealPython {
    fn prepare(&mut self) -> Result<(), String> {
        let path = match &self.override_path {
            Some(p) => p.clone(),
            None => match std::env::current_exe() {
                Ok(exe) => locate_from(&exe)?,
                Err(e) => return Err(format!("iris: cannot read this binary's own path: {e}")),
            },
        };
        if !is_executable(&path) {
            return Err(format!("iris: the Python fallback at {} is not an executable file", path.display()));
        }
        self.resolved = Some(path);
        Ok(())
    }

    fn launch(&mut self, args: &[OsString]) -> Launch {
        let Some(path) = self.resolved.clone() else { return Launch::Failed("iris: the Python fallback was not prepared".to_string()) };
        let mut command = Command::new(&path);
        command.args(args);
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            let err = command.exec();
            Launch::Failed(format!("iris: could not run the Python fallback at {}: {err}", path.display()))
        }
        #[cfg(not(unix))]
        {
            match command.status() {
                Ok(status) => Launch::Exited(status.code().unwrap_or(1)),
                Err(err) => Launch::Failed(format!("iris: could not run the Python fallback at {}: {err}", path.display())),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("iris-handoff-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::canonicalize(&dir).unwrap()
    }

    fn tree(root: &Path) {
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::create_dir_all(root.join("iris")).unwrap();
        fs::write(root.join("bin/iris"), "#!/bin/sh\n").unwrap();
        fs::write(root.join("iris/cli.py"), "").unwrap();
    }

    #[test]
    fn the_python_is_the_nearest_trusted_bin_iris_beside_the_package() {
        let root = scratch("near");
        tree(&root);
        fs::create_dir_all(root.join("rust/target/debug")).unwrap();
        fs::write(root.join("rust/target/debug/iris"), "").unwrap();
        assert_eq!(locate_from(&root.join("rust/target/debug/iris")), Ok(root.join("bin/iris")));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_bin_iris_without_the_package_is_not_the_python() {
        let root = scratch("nopkg");
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::write(root.join("bin/iris"), "").unwrap();
        fs::create_dir_all(root.join("x")).unwrap();
        fs::write(root.join("x/iris"), "").unwrap();
        let err = locate_from(&root.join("x/iris")).unwrap_err();
        assert!(err.starts_with("iris: cannot find the Python fallback"), "{err}");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_front_installed_as_bin_iris_does_not_find_itself() {
        let root = scratch("self");
        tree(&root);
        assert!(locate_from(&root.join("bin/iris")).unwrap_err().starts_with("iris: cannot find"));
        fs::remove_dir_all(&root).unwrap();
    }

    fn chmod(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    /// A tree the planted-candidate tests share: the front at `<root>/rust/target/debug/iris`, a `bin/iris` and `iris/cli.py` above it.
    fn planted(name: &str) -> (PathBuf, PathBuf) {
        let root = scratch(name);
        tree(&root);
        fs::create_dir_all(root.join("rust/target/debug")).unwrap();
        let exe = root.join("rust/target/debug/iris");
        fs::write(&exe, "").unwrap();
        (root, exe)
    }

    #[test]
    fn a_candidate_that_another_user_owns_is_refused_by_name() {
        let (root, exe) = planted("otheruid");
        let me = current_uid();
        assert_eq!(locate_with(&exe, me), Ok(root.join("bin/iris")));
        // judged as another user (not root), everything in the tree is somebody else's: the planted-in-a-parent attack
        let err = locate_with(&exe, me.wrapping_add(4242)).unwrap_err();
        assert!(err.starts_with("iris: refusing the Python fallback at "), "{err}");
        assert!(err.contains("is owned by uid"), "{err}");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_world_writable_directory_above_the_candidate_is_refused_unless_it_is_sticky() {
        let (root, exe) = planted("ww");
        let me = current_uid();
        chmod(&root, 0o777);
        let err = locate_with(&exe, me).unwrap_err();
        assert!(err.contains("is writable by everyone and not sticky"), "{err}");
        assert!(err.contains(&root.display().to_string()), "{err}");
        chmod(&root, 0o1777);
        assert_eq!(locate_with(&exe, me), Ok(root.join("bin/iris")), "a sticky directory is what /tmp is: nobody can replace another's file");
        chmod(&root, 0o775);
        chmod(&root.join("bin"), 0o777);
        assert!(locate_with(&exe, me).unwrap_err().contains("writable by everyone"), "the bin directory itself");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_world_writable_directory_nobody_else_can_reach_is_trusted() {
        // seen on a real box: a checkouts' parent is 0777 under a home that is 0750. The shielding directory must lack search for others.
        let (root, exe) = planted("shield");
        let me = current_uid();
        chmod(&root, 0o770);
        chmod(&root.join("bin"), 0o777);
        chmod(&root.join("bin/iris"), 0o777);
        assert_eq!(locate_with(&exe, me), Ok(root.join("bin/iris")), "below a directory others cannot search, world-writable is not reachable");
        // the control: the same tree with search for others restored is the planted-in-a-parent case again
        chmod(&root, 0o775);
        assert!(locate_with(&exe, me).unwrap_err().contains("writable by everyone"));
        // ownership is never shielded
        chmod(&root, 0o770);
        assert!(locate_with(&exe, me.wrapping_add(4242)).unwrap_err().contains("is owned by uid"));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_world_writable_bin_iris_or_cli_py_is_refused() {
        let (root, exe) = planted("wwfile");
        let me = current_uid();
        chmod(&root.join("bin/iris"), 0o757);
        assert!(locate_with(&exe, me).unwrap_err().contains("bin/iris is writable by everyone"));
        chmod(&root.join("bin/iris"), 0o755);
        chmod(&root.join("iris/cli.py"), 0o666);
        assert!(locate_with(&exe, me).unwrap_err().contains("cli.py is writable by everyone"));
        chmod(&root.join("iris/cli.py"), 0o644);
        chmod(&root.join("iris"), 0o777);
        assert!(locate_with(&exe, me).unwrap_err().contains("iris is writable by everyone and not sticky"));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn an_untrusted_nearer_candidate_is_skipped_for_a_trusted_one_further_up_and_named_when_none_is() {
        let (root, exe) = planted("skip");
        let me = current_uid();
        // a nearer, world-writable candidate inside the tree; the real one is above it
        let inner = root.join("rust");
        fs::create_dir_all(inner.join("bin")).unwrap();
        fs::create_dir_all(inner.join("iris")).unwrap();
        fs::write(inner.join("bin/iris"), "").unwrap();
        fs::write(inner.join("iris/cli.py"), "").unwrap();
        chmod(&inner.join("bin/iris"), 0o777);
        assert_eq!(locate_with(&exe, me), Ok(root.join("bin/iris")), "a planted nearer candidate never wins");
        chmod(&root.join("bin/iris"), 0o777);
        let err = locate_with(&exe, me).unwrap_err();
        assert!(err.contains(&inner.join("bin/iris").display().to_string()), "the NEAREST refusal is the one named: {err}");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_tree_a_shared_group_can_write_is_refused_and_a_private_group_is_not() {
        let (root, exe) = planted("group");
        let me = current_uid();
        for (which, mode) in [("", 0o775), ("bin", 0o775), ("bin/iris", 0o775), ("iris/cli.py", 0o664)] {
            chmod(&root.join(which), mode);
            let err = locate_judging(&exe, me, &|_| false).unwrap_err();
            assert!(err.contains("is writable by its group"), "{which}: {err}");
            assert_eq!(locate_judging(&exe, me, &|_| true), Ok(root.join("bin/iris")), "{which}");
            chmod(&root.join(which), mode & !0o020);
        }
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_missing_override_is_a_named_error_and_not_a_search() {
        let mut p = RealPython::new(Some(PathBuf::from("/nonexistent/bin/iris")));
        let err = p.prepare().unwrap_err();
        assert!(err.contains("is not an executable file"), "{err}");
    }
}
