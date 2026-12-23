//! What a session that is gone leaves in its `downloads/` directory (`session._discard_partial_downloads`, P8-37): the half-written files Chrome named by GUID and iris never adopted.
//!
//! The reaper runs at every entrypoint and has only the record, so a downloads session that nobody closed would leave `<artifact_dir>/downloads` behind and with it the artifact
//! directory, which is removed only when EMPTY. A discard is by NAME relative to a directory descriptor opened `O_NOFOLLOW` (a link there is unlinked, never followed), and takes either
//! the exact GUIDs a closing session's tracker was told about ([`remember_unadopted`], handed from the close to the reap that follows it, as `session._UNADOPTED` is) or, with no tracker to
//! ask (the owner process is gone), only names shaped exactly like Chrome's temp file (a canonical UUID, with `.crdownload` allowed).

use std::collections::HashMap;
use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Mutex;

/// The directory a session that opted in to saving downloads has inside its artifact directory (`paths.DOWNLOADS_DIRNAME`).
pub const DOWNLOADS_DIRNAME: &str = "downloads";
/// Chrome's suffix on a file it is still writing.
pub const TEMP_SUFFIX: &str = ".crdownload";

static UNADOPTED: Mutex<Option<HashMap<String, Vec<String>>>> = Mutex::new(None);

/// `CHROME_TEMP_RE`: a canonical UUID (8-4-4-4-12 hex), the exact shape Chrome gives its temp file, with `.crdownload` allowed (`is_chrome_temp_name`).
#[must_use]
pub fn is_chrome_temp_name(name: &str) -> bool {
    let core = name.strip_suffix(TEMP_SUFFIX).unwrap_or(name);
    let groups: Vec<&str> = core.split('-').collect();
    groups.len() == 5 && [8, 4, 4, 4, 12].iter().zip(&groups).all(|(n, g)| g.len() == *n && g.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// `paths.DOWNLOAD_GUID_RE`: a hex-and-dash token, 8 to 64 long, that cannot hold a separator.
fn guid_ok(guid: &str) -> bool {
    let b = guid.as_bytes();
    (8..=64).contains(&b.len()) && b[0].is_ascii_hexdigit() && b[b.len() - 1].is_ascii_hexdigit() && b[1..b.len() - 1].iter().all(|c| c.is_ascii_hexdigit() || *c == b'-')
}

/// `session._remember_unadopted`: keep what a closing session left unadopted for the reap that follows its close. Consumed once, by [`take_unadopted`].
pub fn remember_unadopted(sid: &str, guids: Vec<String>) {
    if let Ok(mut g) = UNADOPTED.lock() {
        g.get_or_insert_with(HashMap::new).insert(sid.to_string(), guids);
    }
}

/// `_UNADOPTED.pop(sid, None)`.
#[must_use]
pub fn take_unadopted(sid: &str) -> Option<Vec<String>> {
    UNADOPTED.lock().ok().and_then(|mut g| g.as_mut().and_then(|m| m.remove(sid)))
}

fn open_dir_nofollow(path: &str) -> io::Result<OwnedFd> {
    let c = CString::new(path).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: `c` is a valid NUL-terminated path for the length of the call; the descriptor it returns is owned by the `OwnedFd` below.
    let fd = unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just returned by `open` and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn unlinkat(dir: &OwnedFd, name: &str) -> bool {
    let Ok(c) = CString::new(name) else { return false };
    // SAFETY: `dir` is open and `c` is NUL-terminated.
    unsafe { libc::unlinkat(dir.as_raw_fd(), c.as_ptr(), 0) == 0 }
}

fn openat_dir_nofollow(dir: &OwnedFd, name: &str) -> io::Result<OwnedFd> {
    let c = CString::new(name).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: `dir` is an open descriptor and `c` a valid NUL-terminated name for the length of the call; the descriptor it returns is owned by the `OwnedFd` below.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just returned by `openat` and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// A descriptor for the artifact directory itself, opened `O_NOFOLLOW | O_DIRECTORY`, or `None` when it is not a plain directory THERE (a link, a file, missing, not absolute). A discard acts
/// on what a RECORD names, a record is a user-writable file, and a path that ends in a link was followed by every `<artifact_dir>/<name>` the kernel resolved, so the link's target lost its own
/// `uploads/` and `downloads/` (audit 2026-12-07, finding 3). Everything below is done RELATIVE to this descriptor, never by the path again. A trailing slash is dropped first: it makes the
/// kernel follow a link on the last component too.
fn open_artifact_dir(artifact_dir: &str) -> Option<OwnedFd> {
    if !artifact_dir.starts_with('/') {
        return None;
    }
    let trimmed = artifact_dir.trim_end_matches('/');
    open_dir_nofollow(if trimmed.is_empty() { "/" } else { trimmed }).ok()
}

/// `paths.discard_unadopted(artifact_dir, guids)`: remove what Chrome was writing and iris never named; how many files. With `guids` (the GUIDs the session's tracker was told about and
/// has not adopted) only `<guid>` and `<guid>.crdownload` for each is removed, so a file iris named is never taken for a partial whatever it is called; with `None` only names shaped
/// exactly like Chrome's temp file go. A directory that is not a plain directory there (a link, missing) is left alone. Never fails.
#[must_use]
pub fn discard_unadopted(artifact_dir: &str, guids: Option<&[String]>) -> usize {
    let Some(afd) = open_artifact_dir(artifact_dir) else { return 0 };
    let Ok(dfd) = openat_dir_nofollow(&afd, DOWNLOADS_DIRNAME) else { return 0 };
    if let Some(guids) = guids {
        return guids.iter().filter(|g| guid_ok(g)).map(|g| [g.clone(), format!("{g}{TEMP_SUFFIX}")].iter().filter(|n| unlinkat(&dfd, n)).count()).sum();
    }
    // listed through the descriptor, so the names are those of the directory that was opened and not of whatever the path means a moment later
    let Ok(rd) = std::fs::read_dir(format!("/proc/self/fd/{}", dfd.as_raw_fd())) else { return 0 };
    rd.flatten().filter_map(|e| e.file_name().into_string().ok()).filter(|n| is_chrome_temp_name(n)).filter(|n| unlinkat(&dfd, n)).count()
}

/// `paths.remove_empty_downloads_dir(artifact_dir)`: `rmdir` the downloads directory when it holds nothing (the kernel enforces "nothing"), so the artifact directory above it can be
/// reaped when it holds nothing else. Relative to the artifact directory's own descriptor, so a link there removes nothing; `rmdir` of a link is refused by the kernel too.
#[must_use]
pub fn remove_empty_downloads_dir(artifact_dir: &str) -> bool {
    let Some(afd) = open_artifact_dir(artifact_dir) else { return false };
    let Ok(c) = CString::new(DOWNLOADS_DIRNAME) else { return false };
    // SAFETY: `afd` is open and `c` is NUL-terminated.
    unsafe { libc::unlinkat(afd.as_raw_fd(), c.as_ptr(), libc::AT_REMOVEDIR) == 0 }
}

/// The directory a session that uploaded has inside its artifact directory (`uploads.STAGE_DIRNAME`): the private copies the page was handed, never the caller's file.
pub const UPLOADS_DIRNAME: &str = "uploads";

/// `uploads.discard_staging(artifact_dir)`: remove every staged copy of a session (its close, and its reaping). Never fails; `true` when the directory is gone. A link or a file
/// where the directory should be is NEVER followed or removed, and neither is a link where the ARTIFACT directory should be (`fstatat` with no follow, relative to a descriptor opened
/// `O_NOFOLLOW`, never `stat` of a path): what a caller put there is not iris's to delete, and a record is a caller's.
#[must_use]
pub fn discard_staging(artifact_dir: &str) -> bool {
    let Some(afd) = open_artifact_dir(artifact_dir) else { return false };
    let Ok(c) = CString::new(UPLOADS_DIRNAME) else { return false };
    let looked = || -> Option<libc::mode_t> {
        // SAFETY: an all-zero `stat` is a valid value for the call to fill in.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `afd` is open, `c` is NUL-terminated and `st` is a writable `stat`.
        (unsafe { libc::fstatat(afd.as_raw_fd(), c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } == 0).then_some(st.st_mode)
    };
    if looked().is_none_or(|mode| mode & libc::S_IFMT != libc::S_IFDIR) {
        return false;
    }
    // `remove_dir_all` does not follow a link inside the tree (it unlinks it), as `shutil.rmtree` does not, and a link that replaces `uploads` after the look above is unlinked, not entered.
    // The path runs through the artifact directory's own descriptor (`/proc/self/fd`), so the directory it names is the one that was opened.
    let _ = std::fs::remove_dir_all(format!("/proc/self/fd/{}/{UPLOADS_DIRNAME}", afd.as_raw_fd()));
    looked().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_discard_of_staged_uploads_takes_the_directory_and_never_follows_a_link() {
        let root = std::env::temp_dir().join(format!("iris-staging-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let up = root.join(UPLOADS_DIRNAME);
        std::fs::create_dir_all(up.join("n1-abcdefgh/1")).unwrap();
        std::fs::write(up.join("n1-abcdefgh/1/a.txt"), b"x").unwrap();
        let dir = root.to_str().unwrap();
        assert!(discard_staging(dir));
        assert!(!up.exists());
        // a link where the directory should be is left alone, and so is what it points at
        let victim = root.join("victim");
        std::fs::create_dir_all(&victim).unwrap();
        std::fs::write(victim.join("keep"), b"x").unwrap();
        std::os::unix::fs::symlink(&victim, &up).unwrap();
        assert!(!discard_staging(dir));
        assert!(victim.join("keep").exists());
        assert!(!discard_staging(&format!("{dir}/nothing-here")));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn only_a_canonical_uuid_is_chromes_temp_name() {
        assert!(is_chrome_temp_name("0b1f2c3d-4e5f-6789-abcd-ef0123456789"));
        assert!(is_chrome_temp_name("0b1f2c3d-4e5f-6789-abcd-ef0123456789.crdownload"));
        assert!(!is_chrome_temp_name("report.pdf"));
        assert!(!is_chrome_temp_name("0b1f2c3d-4e5f-6789-abcd-ef012345678"));
        assert!(!is_chrome_temp_name("0b1f2c3d-4e5f-6789-abcd-ef0123456789.pdf"));
    }

    #[test]
    fn what_a_close_remembers_is_taken_once() {
        remember_unadopted("s-partials-test", vec!["abcdef01-2345".to_string()]);
        assert_eq!(take_unadopted("s-partials-test"), Some(vec!["abcdef01-2345".to_string()]));
        assert_eq!(take_unadopted("s-partials-test"), None);
    }

    #[test]
    fn a_discard_takes_the_named_guids_and_a_sweep_takes_only_uuid_shapes() {
        let root = std::env::temp_dir().join(format!("iris-partials-{}", std::process::id()));
        let dl = root.join(DOWNLOADS_DIRNAME);
        std::fs::create_dir_all(&dl).unwrap();
        let uuid = "0b1f2c3d-4e5f-6789-abcd-ef0123456789";
        let other = "11111111-2222-3333-4444-555555555555";
        for n in [uuid.to_string(), format!("{other}.crdownload"), "kept.pdf".to_string()] {
            std::fs::write(dl.join(n), b"x").unwrap();
        }
        let dir = root.to_str().unwrap();
        // exact: only the guid asked for, and not the file iris named
        assert_eq!(discard_unadopted(dir, Some(&[uuid.to_string(), "../escape".to_string()])), 1);
        assert!(dl.join("kept.pdf").exists());
        // the sweep: what is shaped like Chrome's temp file
        assert_eq!(discard_unadopted(dir, None), 1);
        assert!(!remove_empty_downloads_dir(dir), "a named download keeps the directory");
        std::fs::remove_file(dl.join("kept.pdf")).unwrap();
        assert!(remove_empty_downloads_dir(dir));
        std::fs::remove_dir(&root).unwrap();
    }
}
