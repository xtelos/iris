//! The GUARD a profile file must pass before it may use one of the three POWERS (`start`, a remote `host`, `login`; `localprofiles` is the reader).
//!
//! A profile file used to be data only. Three powers were refused by name because each makes iris run, dial or type something the file chose: `start` is a shell
//! command, a remote `host` says where a verdict is about, `login` names the credential key typed into a page. The owner ruled (2026-12-18) that a file may carry them
//! again, so an app is described by a file and not by the binary, on one condition: the file is the user's own, in the user's own profiles directory, and nobody
//! else can have written it.
//!
//! The guard is judged from the PATHS, through a seam ([`Fs`]) so every refusal has a test that does not need another user's file:
//!
//! 1. this process's user id can be read, and the mode and owner of a path can be read (Windows cannot: the powers are then REFUSED, never assumed safe);
//! 2. the profiles directory is a real directory (not a symlink, nothing in its path resolves elsewhere: `realpath(dir)` is `realpath(parent)/<its name>`), owned by
//!    this user and not writable by group or others;
//! 3. the file is a regular file (not a symlink), owned by this user, not writable by group or others;
//! 4. the file's real path is `<real dir>/<its name>`: inside the directory the guard just judged, never a link out of it.
//!
//! A file that uses a power and fails any of them is REFUSED WHOLE by the caller with the sentence returned here (never loaded with the power dropped: a dropped
//! `host` would turn a remote app into a localhost one, a verdict about the wrong host). A file that uses none is never judged here.
//!
//! The file's own owner and mode are also read off the OPEN DESCRIPTOR for every profile file (`localprofiles::open_judged`, whatever the file says); this module
//! judges the PATH again, so a swap between the read and the judgement is seen, and so a test can say "another uid" without owning one.

use std::path::{Path, PathBuf};

/// The two facts of a path the guard reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stat {
    pub uid: u32,
    /// The permission bits (`st_mode & 0o7777`).
    pub mode: u32,
    pub is_dir: bool,
    pub is_file: bool,
    pub is_symlink: bool,
}

/// What the guard asks the machine. [`RealFs`] answers from the operating system; a test answers from a table.
pub trait Fs {
    /// This process's effective user id, or `None` where there is none to read.
    fn euid(&self) -> Option<u32>;
    /// `lstat`: a symbolic link is described, never followed.
    fn lstat(&self, path: &Path) -> Result<Stat, String>;
    /// `realpath`: every symbolic link resolved.
    fn realpath(&self, path: &Path) -> Result<PathBuf, String>;
}

/// The operating system's answers.
pub struct RealFs;

#[cfg(unix)]
impl Fs for RealFs {
    fn euid(&self) -> Option<u32> {
        // SAFETY: `geteuid` takes no argument and cannot fail.
        Some(unsafe { libc::geteuid() })
    }

    fn lstat(&self, path: &Path) -> Result<Stat, String> {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
        let t = m.file_type();
        Ok(Stat { uid: m.uid(), mode: m.mode() & 0o7777, is_dir: t.is_dir(), is_file: t.is_file(), is_symlink: t.is_symlink() })
    }

    fn realpath(&self, path: &Path) -> Result<PathBuf, String> {
        std::fs::canonicalize(path).map_err(|e| e.to_string())
    }
}

#[cfg(not(unix))]
impl Fs for RealFs {
    fn euid(&self) -> Option<u32> {
        None
    }

    fn lstat(&self, _path: &Path) -> Result<Stat, String> {
        Err("this platform reports no owner or permission bits".to_string())
    }

    fn realpath(&self, path: &Path) -> Result<PathBuf, String> {
        std::fs::canonicalize(path).map_err(|e| e.to_string())
    }
}

fn writable_by_others(mode: u32) -> bool {
    mode & 0o022 != 0
}

fn shown(path: &Path) -> String {
    crate::pyprint::printable(&path.to_string_lossy(), Some(120)).into_string()
}

/// Judge the profile file `file_name` of the directory `dir`. `Ok(())` when the file may use its powers, else the sentence that says why not (the caller adds
/// which powers and that the file is refused whole).
///
/// # Errors
/// The first guard check that failed, as a sentence.
pub fn check(fs: &dyn Fs, dir: &Path, file_name: &std::ffi::OsStr) -> Result<(), String> {
    let Some(me) = fs.euid() else {
        return Err("this platform does not say which user this process runs as, so who owns a file cannot be judged and a profile file's powers are refused".to_string());
    };
    // the directory: a real directory of this user's, no link anywhere in its path
    let (Some(parent), Some(name)) = (dir.parent(), dir.file_name()) else {
        return Err(format!("the profiles directory {} has no parent to judge it against", shown(dir)));
    };
    let real_parent = fs.realpath(parent).map_err(|e| format!("the parent of the profiles directory could not be resolved ({})", crate::pyprint::printable(&e, Some(80)).as_str()))?;
    let expected = real_parent.join(name);
    let real_dir = fs.realpath(dir).map_err(|e| format!("the profiles directory could not be resolved ({})", crate::pyprint::printable(&e, Some(80)).as_str()))?;
    if real_dir != expected {
        return Err(format!("the profiles directory {} is a symbolic link or lies behind one (it resolves to {}): a profile file's powers are only honoured in the user's own directory", shown(dir), shown(&real_dir)));
    }
    let dstat = fs.lstat(&real_dir).map_err(|e| format!("the profiles directory could not be read ({})", crate::pyprint::printable(&e, Some(80)).as_str()))?;
    if !dstat.is_dir || dstat.is_symlink {
        return Err(format!("the profiles directory {} is not a plain directory", shown(dir)));
    }
    if dstat.uid != me {
        return Err(format!("the profiles directory {} is owned by uid {}, not this user (uid {me})", shown(dir), dstat.uid));
    }
    if writable_by_others(dstat.mode) {
        return Err(format!("the profiles directory {} is writable by group or others (mode {:04o}): chmod 700 it", shown(dir), dstat.mode));
    }
    // the file: a regular file of this user's, not writable by anyone else, inside the directory just judged
    let path = dir.join(file_name);
    let fstat = fs.lstat(&path).map_err(|e| format!("the file could not be read ({})", crate::pyprint::printable(&e, Some(80)).as_str()))?;
    if fstat.is_symlink {
        return Err("the file is a symbolic link, which is never followed to read a power".to_string());
    }
    if !fstat.is_file {
        return Err("the file is not a regular file".to_string());
    }
    if fstat.uid != me {
        return Err(format!("the file is owned by uid {}, not this user (uid {me})", fstat.uid));
    }
    if writable_by_others(fstat.mode) {
        return Err(format!("the file is writable by group or others (mode {:04o}): chmod 600 it", fstat.mode));
    }
    let real_file = fs.realpath(&path).map_err(|e| format!("the file could not be resolved ({})", crate::pyprint::printable(&e, Some(80)).as_str()))?;
    if real_file != real_dir.join(file_name) {
        return Err(format!("the file resolves to {}, outside the profiles directory", shown(&real_file)));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::ffi::OsStr;

    /// A machine in a table: what each path is, and where each link points.
    struct Fake {
        me: Option<u32>,
        stats: BTreeMap<PathBuf, Result<Stat, String>>,
        real: BTreeMap<PathBuf, PathBuf>,
    }

    fn dir_stat(uid: u32, mode: u32) -> Stat {
        Stat { uid, mode, is_dir: true, is_file: false, is_symlink: false }
    }

    fn file_stat(uid: u32, mode: u32) -> Stat {
        Stat { uid, mode, is_dir: false, is_file: true, is_symlink: false }
    }

    /// `/cfg/iris/profiles/demo.json`, all of it the user's (uid 1000), the directory 0700 and the file 0600.
    fn good() -> Fake {
        let mut f = Fake { me: Some(1000), stats: BTreeMap::new(), real: BTreeMap::new() };
        f.stats.insert("/cfg/iris/profiles".into(), Ok(dir_stat(1000, 0o700)));
        f.stats.insert("/cfg/iris/profiles/demo.json".into(), Ok(file_stat(1000, 0o600)));
        f
    }

    impl Fs for Fake {
        fn euid(&self) -> Option<u32> {
            self.me
        }
        fn lstat(&self, path: &Path) -> Result<Stat, String> {
            self.stats.get(path).cloned().unwrap_or_else(|| Err(format!("no such path {}", path.display())))
        }
        fn realpath(&self, path: &Path) -> Result<PathBuf, String> {
            Ok(self.real.get(path).cloned().unwrap_or_else(|| path.to_path_buf()))
        }
    }

    fn run(f: &Fake) -> Result<(), String> {
        check(f, Path::new("/cfg/iris/profiles"), OsStr::new("demo.json"))
    }

    #[test]
    fn an_own_file_in_an_own_private_directory_passes() {
        assert_eq!(run(&good()), Ok(()));
    }

    #[test]
    fn a_file_another_user_owns_is_refused() {
        let mut f = good();
        f.stats.insert("/cfg/iris/profiles/demo.json".into(), Ok(file_stat(0, 0o600)));
        let why = run(&f).unwrap_err();
        assert!(why.starts_with("the file is owned by uid 0, not this user (uid 1000)"), "{why}");
    }

    #[test]
    fn a_directory_another_user_owns_is_refused() {
        let mut f = good();
        f.stats.insert("/cfg/iris/profiles".into(), Ok(dir_stat(0, 0o700)));
        let why = run(&f).unwrap_err();
        assert!(why.contains("is owned by uid 0, not this user (uid 1000)"), "{why}");
    }

    #[test]
    fn a_group_writable_or_world_writable_file_is_refused() {
        for mode in [0o660, 0o620, 0o666, 0o602] {
            let mut f = good();
            f.stats.insert("/cfg/iris/profiles/demo.json".into(), Ok(file_stat(1000, mode)));
            let why = run(&f).unwrap_err();
            assert!(why.starts_with("the file is writable by group or others"), "{mode:o}: {why}");
        }
    }

    #[test]
    fn a_group_or_world_readable_file_is_fine_because_a_profile_holds_no_secret() {
        let mut f = good();
        f.stats.insert("/cfg/iris/profiles/demo.json".into(), Ok(file_stat(1000, 0o644)));
        assert_eq!(run(&f), Ok(()));
    }

    #[test]
    fn a_group_writable_or_world_writable_directory_is_refused() {
        for mode in [0o770, 0o720, 0o777, 0o702] {
            let mut f = good();
            f.stats.insert("/cfg/iris/profiles".into(), Ok(dir_stat(1000, mode)));
            let why = run(&f).unwrap_err();
            assert!(why.contains("is writable by group or others"), "{mode:o}: {why}");
        }
    }

    #[test]
    fn a_symlink_that_points_outside_the_directory_is_refused() {
        let mut f = good();
        f.stats.insert("/cfg/iris/profiles/demo.json".into(), Ok(Stat { is_file: false, is_symlink: true, ..file_stat(1000, 0o777) }));
        f.real.insert("/cfg/iris/profiles/demo.json".into(), "/elsewhere/demo.json".into());
        assert!(run(&f).unwrap_err().starts_with("the file is a symbolic link"), "{:?}", run(&f));
        // the same link as a path that merely RESOLVES elsewhere (the descriptor says a plain file): still outside
        let mut g = good();
        g.real.insert("/cfg/iris/profiles/demo.json".into(), "/elsewhere/demo.json".into());
        let why = run(&g).unwrap_err();
        assert!(why.starts_with("the file resolves to /elsewhere/demo.json, outside the profiles directory"), "{why}");
    }

    #[test]
    fn a_profiles_directory_that_is_a_symlink_is_refused() {
        let mut f = good();
        f.real.insert("/cfg/iris/profiles".into(), "/elsewhere/profiles".into());
        let why = run(&f).unwrap_err();
        assert!(why.starts_with("the profiles directory /cfg/iris/profiles is a symbolic link or lies behind one (it resolves to /elsewhere/profiles)"), "{why}");
    }

    #[test]
    fn a_link_higher_up_that_the_parent_resolves_through_is_fine_when_the_directory_is_what_it_names() {
        // `/cfg` is a link to `/data/cfg`: the parent and the directory both resolve through it, and the directory is still `<real parent>/profiles`
        let mut f = good();
        f.real.insert("/cfg/iris".into(), "/data/cfg/iris".into());
        f.real.insert("/cfg/iris/profiles".into(), "/data/cfg/iris/profiles".into());
        f.real.insert("/cfg/iris/profiles/demo.json".into(), "/data/cfg/iris/profiles/demo.json".into());
        f.stats.insert("/data/cfg/iris/profiles".into(), Ok(dir_stat(1000, 0o700)));
        assert_eq!(run(&f), Ok(()));
    }

    #[test]
    fn a_platform_that_cannot_say_who_owns_a_file_refuses_the_powers() {
        let mut f = good();
        f.me = None;
        let why = run(&f).unwrap_err();
        assert!(why.contains("does not say which user this process runs as") && why.contains("powers are refused"), "{why}");
    }

    #[test]
    fn a_platform_that_cannot_read_the_mode_refuses_the_powers() {
        let mut f = good();
        f.stats.insert("/cfg/iris/profiles/demo.json".into(), Err("this platform reports no owner or permission bits".into()));
        let why = run(&f).unwrap_err();
        assert!(why.starts_with("the file could not be read (this platform reports no owner or permission bits)"), "{why}");
    }

    #[test]
    fn the_real_machine_agrees_with_the_table_about_a_private_directory() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
            let root = std::env::temp_dir().join(format!("iris-guard-{}-{:08x}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos()));
            let dir = root.join("iris").join("profiles");
            std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir).unwrap();
            let file = dir.join("demo.json");
            std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&file).unwrap();
            assert_eq!(check(&RealFs, &dir, OsStr::new("demo.json")), Ok(()));
            std::fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o660)).unwrap();
            assert!(check(&RealFs, &dir, OsStr::new("demo.json")).unwrap_err().starts_with("the file is writable by group or others"));
            let _ = std::fs::remove_dir_all(&root);
        }
    }
}
