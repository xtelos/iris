//! Keeping a child, and everything it ever starts, from executing anything under some directories (Landlock): what iris uses to keep an app it launched on WSL
//! from running a Windows program by its path, and so from opening the user's own browser.
//!
//! The restriction is laid on the child between `fork` and `exec` and no process can shed it: not one handed a clean environment, not a detached one. It
//! takes `no_new_privs` with it, so a setuid program inside does not elevate, and `mount` is refused. Only EXECUTE is withheld. Moving and linking files
//! across directories, which any Landlock domain refuses unless it is granted, is granted everywhere.

use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

const EXECUTE: u64 = 1;
const REFER: u64 = 1 << 13;
const CREATE_RULESET_VERSION: libc::c_uint = 1;
const RULE_PATH_BENEATH: libc::c_int = 1;

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
}

#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: libc::c_int,
}

/// Where Windows drives are mounted (WSL), from the text of `/proc/mounts`.
#[must_use]
pub fn windows_drives(mounts: &str) -> Vec<PathBuf> {
    mounts
        .lines()
        .filter_map(|line| {
            let mut f = line.split_whitespace();
            let (_, at, kind, options) = (f.next()?, f.next()?, f.next()?, f.next()?);
            let drive = kind == "drvfs" || (kind == "9p" && options.split([',', ';']).any(|o| o == "aname=drvfs"));
            // the kernel writes a space, a tab, a newline and a backslash of a path as three octal digits
            drive.then(|| PathBuf::from(at.replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\")))
        })
        .collect()
}

/// A restriction made in this process and laid on each child it is [`Confinement::apply`]'d to.
#[derive(Clone)]
pub struct Confinement(Arc<OwnedFd>);

impl Confinement {
    /// Everything may be executed except what lies under one of `denied` (absolute paths).
    ///
    /// # Errors
    /// This kernel has no Landlock that can do it (ABI 2 or later), or the rules could not be made.
    pub fn no_execute_under(denied: &[PathBuf]) -> io::Result<Confinement> {
        // SAFETY: the version query takes a null attribute and size 0.
        let abi = unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, std::ptr::null::<RulesetAttr>(), 0_usize, CREATE_RULESET_VERSION) };
        if abi < 2 {
            return Err(io::Error::other(format!("this kernel's Landlock is missing or too old (ABI {abi}, 2 is needed)")));
        }
        let attr = RulesetAttr { handled_access_fs: EXECUTE | REFER };
        // SAFETY: `attr` is a live ruleset attribute of the size given.
        let fd = unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, &raw const attr, std::mem::size_of::<RulesetAttr>(), 0) };
        let fd = libc::c_int::try_from(fd).ok().filter(|fd| *fd >= 0).ok_or_else(io::Error::last_os_error)?;
        // SAFETY: the call returned a new descriptor, close-on-exec, that nothing else owns.
        let ruleset = unsafe { OwnedFd::from_raw_fd(fd) };
        allow(&ruleset, Path::new("/"), REFER)?;
        grant_around(&ruleset, Path::new("/"), denied)?;
        Ok(Confinement(Arc::new(ruleset)))
    }

    /// Lay it on the child `cmd` will start.
    pub fn apply(&self, cmd: &mut Command) {
        let ruleset = Arc::clone(&self.0);
        // SAFETY: between fork and exec only two system calls are made, on a descriptor the closure owns; nothing allocates.
        unsafe {
            cmd.pre_exec(move || {
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 || libc::syscall(libc::SYS_landlock_restrict_self, ruleset.as_raw_fd(), 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
}

/// Allow execution in everything under `dir` but `denied`. A directory on the way to a denied one is walked into and never granted itself. A link is not
/// followed (what it points at is granted, or not, where it really is).
fn grant_around(ruleset: &OwnedFd, dir: &Path, denied: &[PathBuf]) -> io::Result<()> {
    for entry in fs::read_dir(dir)?.flatten() {
        let path = entry.path();
        let Ok(kind) = entry.file_type() else { continue };
        if kind.is_symlink() || denied.contains(&path) {
            continue;
        }
        if denied.iter().any(|d| d.starts_with(&path)) {
            grant_around(ruleset, &path, denied)?;
        } else {
            // an entry that cannot be opened stays ungranted: closed, never open
            let _ = allow(ruleset, &path, EXECUTE);
        }
    }
    Ok(())
}

fn allow(ruleset: &OwnedFd, path: &Path, access: u64) -> io::Result<()> {
    let at = fs::OpenOptions::new().read(true).custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC).open(path)?;
    let attr = PathBeneathAttr { allowed_access: access, parent_fd: at.as_raw_fd() };
    // SAFETY: `attr` is a live path-beneath attribute and both descriptors are open.
    let done = unsafe { libc::syscall(libc::SYS_landlock_add_rule, ruleset.as_raw_fd(), RULE_PATH_BENEATH, &raw const attr, 0) };
    if done == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

/// Is `path` on a filesystem mounted `noexec` (a program written there would be passed over for the next one of its name)?
#[must_use]
pub fn is_noexec(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(name) = std::ffi::CString::new(path.as_os_str().as_bytes()) else { return true };
    // SAFETY: `name` is a C string and `seen` is a plain struct the call fills.
    unsafe {
        let mut seen: libc::statvfs = std::mem::zeroed();
        libc::statvfs(name.as_ptr(), &raw mut seen) != 0 || seen.f_flag & libc::ST_NOEXEC != 0
    }
}
