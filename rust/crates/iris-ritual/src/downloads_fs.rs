//! The filesystem half of downloads (`iris/paths.py`'s DOWNLOADS section; P8-37): the directory Chrome writes into, and the one move that gives a file its name.
//!
//! A download is the only write in iris that Chrome makes and iris does not, so it goes through THIS door the way every caller-chosen output does: judged (`Door::judge`: the artifact
//! root, a symlinked parent, the denylist), made owner-only, and acted on by a DESCRIPTOR rather than a name that can be swapped. The move never opens a file for writing (it links,
//! renames and chmods). The rules, each with its Python line (`iris/paths.py`) and the test that holds it (`tests/downloads_real.rs`, `tests/downloads_differential.rs`):
//!
//! * a GUID is only joined to a path if it is hex and dashes, 8 to 64 long (`DOWNLOAD_GUID_RE`, 1322; `iris_cdp::downloads::guid_ok`);
//! * a name iris chooses is judged AGAIN at the door: a leaf, no NUL, `/`, `\`, not `.` or `..`, at most 255 bytes (`_download_name_refusal`, 1345);
//! * the session's artifact directory must be a real directory (no symlink, not even a symlinked PARENT: the real path is compared with the two roots iris owns), this user's
//!   (`_owned_session_dir`, 1360);
//! * `<artifact_dir>/downloads` is made `mkdir(0700)` and held to a real directory, this user's, mode 0700, whose real path is exactly `<real session dir>/downloads`; it is re-judged by
//!   EVERY move (`ensure_downloads_dir`, 1387);
//! * the directory is opened `O_NOFOLLOW` and checked against `/proc/self/fd` so a swap for a link between the check and the open is refused (`_open_downloads_dir`, 1495);
//! * the file is opened `O_RDONLY|O_NOFOLLOW|O_NONBLOCK` (a planted link is never followed), must be a regular file of this user's with ONE link and at most the cap, and is hashed
//!   from the descriptor, the bytes counted equal to the size (`adopt_download`, 1515);
//! * the new name is taken by `link(2)` (never replacing: a file or a link there, dangling or not, makes the next candidate the choice), the two names must be the same file, the mode
//!   is set 0600 (no execute bit) and the GUID name is unlinked; a filesystem with no hard links renames after an `lstat` says the name is free;
//! * a discard removes only `<guid>` and `<guid>.crdownload`, by name relative to the directory descriptor (a link is unlinked, never followed), and the sweep of a session whose owner is
//!   gone takes only names shaped exactly like Chrome's temp file (`discard_download`, 1627; `discard_unadopted`, 1651);
//! * a filesystem that keeps no permission bits is refused at open (`downloads_modes_refusal`, 1454).

use std::fs;
use std::io;

use iris_os::path;
use iris_cdp::downloads::guid_ok;
use iris_os::files::{self, Entry, EntryKind, HeldDir};
use iris_state::outpath::{os_error_text, realpath, Door};
use ring::digest;

pub const DOWNLOADS_DIRNAME: &str = "downloads";
const TEMP_SUFFIX: &str = ".crdownload";
/// A saved name is judged again here, because this is the door: whoever calls it, the leaf is a leaf.
const NAME_BYTES_MAX: usize = 255;

/// What an adopted download is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Adopted {
    pub name: String,
    pub path: String,
    pub bytes: i64,
    pub sha256: String,
}

pub use iris_state::partials::is_chrome_temp_name;

/// `_download_name_refusal(name)`: why a name is not a leaf this door will make, or `None`.
#[must_use]
pub fn download_name_refusal(name: &str) -> Option<String> {
    if name.is_empty() {
        return Some("a download needs a non-empty file name".to_string());
    }
    if name.contains('\0') || name.contains('/') || name.contains('\\') {
        return Some("a download's file name cannot hold a path separator or a NUL byte".to_string());
    }
    if name == "." || name == ".." {
        return Some(format!("a download's file name cannot be '{name}'"));
    }
    if name.len() > NAME_BYTES_MAX {
        return Some(format!("a download's file name is longer than {NAME_BYTES_MAX} bytes"));
    }
    None
}

fn is_lnk(m: &fs::Metadata) -> bool {
    m.file_type().is_symlink()
}

/// `_owned_session_dir(artifact_dir)`: is `artifact_dir` a real directory this user owns that sits where iris puts session artifacts? NOT a symlink (`lstat`), owned by this user, and
/// its REAL path inside the artifact root or the sessions' own artifacts directory. A symlinked PARENT is the case `lstat` alone misses (it follows every component but the last), so
/// the real path is compared with the two roots iris owns. An error string, or `None`.
#[must_use]
pub fn owned_session_dir(door: &Door, artifact_dir: &str) -> Option<String> {
    if !path::is_absolute(artifact_dir) || artifact_dir.contains('\0') {
        return Some("the session's artifact directory must be an absolute path".to_string());
    }
    let st = match fs::symlink_metadata(artifact_dir) {
        Ok(st) => st,
        Err(e) => return Some(format!("could not read the session's artifact directory {artifact_dir} ({})", os_error_text(&e, Some(artifact_dir)))),
    };
    if is_lnk(&st) || !st.is_dir() {
        return Some(format!("{artifact_dir} is not a plain directory (a symbolic link is never followed)"));
    }
    if files::owner_uid(&st) != door.euid() {
        return Some(format!("{artifact_dir} is owned by uid {}, not by this user", files::owner_uid(&st)));
    }
    let real = realpath(artifact_dir).unwrap_or_else(|_| artifact_dir.to_string());
    let roots = [door.artifact_root().ok(), Some(door.artifacts_root())];
    for base in roots.into_iter().flatten() {
        if let Ok(base_real) = realpath(&base) {
            if path::is_within(&real, &base_real) {
                return None;
            }
        }
    }
    Some(format!("{artifact_dir} resolves to {real}, outside iris's artifact root and its session directory, so no download directory was made there"))
}

/// `ensure_downloads_dir(artifact_dir)`: `Ok(path)` of `<artifact_dir>/downloads`, a private (0700) directory made or repaired; or `Err(why)`. Judged by `Door::judge` (containment in the
/// artifact root or the session's own directory, the denylist), created `mkdir(0700)` (never a 0755 window), and then held to what it must be: a real directory, not a link, this user's,
/// mode 0700, whose real path is exactly `<real session directory>/downloads`. Called again by every move, so a directory swapped for a link after the open is refused there too.
///
/// # Errors
/// The sentence that refuses.
pub fn ensure_downloads_dir(door: &Door, artifact_dir: &str) -> Result<String, String> {
    if let Some(why) = owned_session_dir(door, artifact_dir) {
        return Err(why);
    }
    let target = path::separated(path::trim_trailing_separators(artifact_dir), DOWNLOADS_DIRNAME);
    let judged = door.judge(&target, true, false, &[artifact_dir.to_string()]);
    if let Some(why) = judged.error {
        return Err(why);
    }
    let judged = judged.target.unwrap_or(target.clone());
    let prepare = || -> io::Result<Result<(), String>> {
        match files::dir_builder(0o700).create(&judged) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        let st = fs::symlink_metadata(&judged)?;
        if is_lnk(&st) || !st.is_dir() {
            return Ok(Err(format!("{judged} is not a plain directory, and iris will not download into a symbolic link")));
        }
        if files::owner_uid(&st) != door.euid() {
            return Ok(Err(format!("{judged} is owned by uid {}, not by this user", files::owner_uid(&st))));
        }
        if files::permission_bits(&st) & 0o077 != 0 {
            files::set_permission_bits(&judged, 0o700)?;
        }
        let want = path::separated(path::trim_trailing_separators(&realpath(artifact_dir).unwrap_or_else(|_| artifact_dir.to_string())), DOWNLOADS_DIRNAME);
        if realpath(&judged).unwrap_or_else(|_| judged.clone()) != want {
            return Ok(Err(format!("{judged} resolves outside the session's artifact directory, so iris refused it")));
        }
        Ok(Ok(()))
    };
    match prepare() {
        Ok(Ok(())) => Ok(judged),
        Ok(Err(why)) => Err(why),
        Err(e) => Err(format!("could not prepare the downloads directory {target} ({})", os_error_text(&e, Some(&judged)))),
    }
}

/// `NO_MODE_FILESYSTEMS`: filesystems that do not keep POSIX permission bits.
const NO_MODE_FILESYSTEMS: [&str; 11] = ["drvfs", "9p", "vfat", "msdos", "exfat", "ntfs", "ntfs3", "cifs", "smb3", "smbfs", "fuse.drvfs"];

/// `_fstype_of(path, mountinfo)`: the filesystem type of the mount holding `path`, or `None` when it cannot say.
fn fstype_of(path: &str, mountinfo: &str) -> Option<String> {
    let real = realpath(path).ok()?;
    let text = fs::read(mountinfo).ok()?;
    let text = String::from_utf8_lossy(&text);
    let (mut best, mut found): (i64, Option<String>) = (-1, None);
    for line in text.lines() {
        let Some((head, tail)) = line.split_once(" - ") else { continue };
        let fields: Vec<&str> = head.split_whitespace().collect();
        if fields.len() < 5 {
            continue;
        }
        let mount = fields[4].replace("\\040", " ");
        let under = real == mount || real.starts_with(&format!("{}/", mount.trim_end_matches('/'))) || mount == "/";
        if under && i64::try_from(mount.chars().count()).unwrap_or(0) > best {
            if let Some(first) = tail.split_whitespace().next() {
                best = i64::try_from(mount.chars().count()).unwrap_or(0);
                found = Some(first.to_string());
            }
        }
    }
    found
}

/// `downloads_modes_refusal(directory, mountinfo)`: `None` when the filesystem under `directory` keeps POSIX permission bits, else the sentence that refuses. iris's two controls on a saved
/// file are mode 0600 (no execute bit, nobody else reads it) and the `.download` suffix on names that run by name; on a filesystem without permission bits the first does not exist, so a
/// session that would save downloads there is refused rather than opened on half its guarantees. Two checks, either refuses: the mount's type, and a MEASUREMENT (a scratch directory
/// made inside `directory`, `chmod` to 0750 and read back, then removed).
#[must_use]
pub fn downloads_modes_refusal(directory: &str, mountinfo: &str) -> Option<String> {
    if let Some(fs_name) = fstype_of(directory, mountinfo) {
        if NO_MODE_FILESYSTEMS.contains(&fs_name.as_str()) {
            return Some(format!("{directory} is on a {fs_name} filesystem, which keeps no permission bits, so the saved file could not be made private or non-executable; point IRIS_ARTIFACT_ROOT at a Linux filesystem"));
        }
    }
    let mut rnd = [0_u8; 4];
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        let _ = io::Read::read_exact(&mut f, &mut rnd);
    }
    let probe = path::separated(directory, &format!(".iris-mode-probe-{}-{}", std::process::id(), rnd.iter().map(|b| format!("{b:02x}")).collect::<String>()));
    if let Err(e) = files::dir_builder(0o700).create(&probe) {
        return Some(format!("could not test whether {directory} keeps permission bits ({})", os_error_text(&e, Some(&probe))));
    }
    let got = files::set_permission_bits(&probe, 0o750).and_then(|()| fs::symlink_metadata(&probe)).map(|m| files::permission_bits(&m));
    let _ = fs::remove_dir(&probe);
    match got {
        Err(e) => Some(format!("could not test whether {directory} keeps permission bits ({})", os_error_text(&e, Some(&probe)))),
        Ok(0o750) => None,
        Ok(got) => Some(format!("{directory} does not keep permission bits (a chmod to 0750 read back as {got:04o}), so the saved file could not be made private or non-executable; point IRIS_ARTIFACT_ROOT at a Linux filesystem")),
    }
}

fn hard_link_refusal(target: &str, nlink: u64) -> String {
    format!("{target} has {nlink} hard links, so iris will not write through it: a link planted beside an artifact would carry the write to a file somewhere else. Remove the extra link or choose another name")
}

/// `_open_downloads_dir(artifact_dir)`: `(directory fd, path)` of the downloads directory, opened `O_NOFOLLOW` and checked; or `Err(why)`.
fn open_downloads_dir(door: &Door, artifact_dir: &str) -> Result<(HeldDir, String), String> {
    let dl = ensure_downloads_dir(door, artifact_dir)?;
    let dfd = HeldDir::open(&dl).map_err(|e| format!("could not open the downloads directory {dl} ({})", os_error_text(&e, Some(&dl))))?;
    let check = || -> Result<(), String> {
        let real_fd = realpath(&dfd.path()).map_err(|e| e.clone())?;
        if real_fd != realpath(&dl).unwrap_or_else(|_| dl.clone()) {
            return Err("it was swapped while it was being opened".to_string());
        }
        let st = dfd.facts().map_err(|e| e.to_string())?;
        if st.uid != door.euid() {
            return Err("it is not owned by this user".to_string());
        }
        Ok(())
    };
    match check() {
        Ok(()) => Ok((dfd, dl)),
        Err(why) => Err(format!("the downloads directory {dl} changed while it was opened ({why})")),
    }
}

/// `adopt_download(artifact_dir, guid, names, max_bytes)`: give a finished download its name. `Ok({name, path, bytes, sha256})`, or `Err(why)`. Never panics.
///
/// The file Chrome wrote is `<downloads>/<guid>`. This opens it `O_RDONLY|O_NOFOLLOW` (a link there is never followed), requires a regular file this user owns with ONE link and at most
/// `max_bytes`, hashes the descriptor (the bytes counted are the bytes hashed, and they must equal the size), takes the first name in `names` that is free by `link(2)` (so a name
/// already there, a file or a link, dangling or not, is never replaced; the next is tried), checks the new name and the descriptor are the same file, sets mode 0600 (no execute bit,
/// no setuid) and unlinks the GUID name. Where the filesystem has no hard links it renames after an `lstat` says the name is free. NOTHING IS EVER OPENED FOR WRITING, EXECUTED OR
/// PREVIEWED. Every name is judged again here ([`download_name_refusal`]), and the directory is re-judged ([`ensure_downloads_dir`]) and opened by descriptor, so a swap for a link is
/// refused.
///
/// # Errors
/// The sentence that refuses.
pub fn adopt_download(door: &Door, artifact_dir: &str, guid: &str, names: &mut dyn Iterator<Item = String>, max_bytes: i64) -> Result<Adopted, String> {
    use std::io::Read;
    if !guid_ok(guid) {
        return Err("that is not the name Chrome gives a download, so iris did not look for it".to_string());
    }
    let (dfd, dl) = open_downloads_dir(door, artifact_dir)?;
    let where_ = path::separated(&dl, guid);
    let src = dfd.open_read(guid).map_err(|e| format!("could not open the downloaded file {where_} ({})", os_error_text(&e, Some(guid))))?;
    let kept = |e: io::Error| format!("could not keep the download ({})", os_error_text(&e, None));
    let st = files::open_file_facts(&src).map_err(kept)?;
    if st.kind != EntryKind::Regular {
        return Err(format!("{where_} is not a regular file, so iris did not keep it"));
    }
    if st.uid != door.euid() {
        return Err(format!("{where_} is owned by uid {}, not by this user, so iris did not keep it", st.uid));
    }
    if st.links != 1 {
        return Err(hard_link_refusal(&where_, st.links));
    }
    let cap = u64::try_from(max_bytes).unwrap_or(0);
    if u64::try_from(st.size).unwrap_or(u64::MAX) > cap {
        return Err(format!("the downloaded file is larger than the cap of {max_bytes} bytes"));
    }
    let mut ctx = digest::Context::new(&digest::SHA256);
    let mut count: u64 = 0;
    {
        // read through the descriptor, never the name: a `File` over a duplicate of it
        let mut file = src.try_clone().map_err(kept)?;
        let mut chunk = vec![0_u8; 1 << 20];
        loop {
            let n = match file.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(kept(e)),
            };
            count += n as u64;
            if count > cap {
                return Err(format!("the downloaded file is larger than the cap of {max_bytes} bytes"));
            }
            ctx.update(&chunk[..n]);
        }
    }
    if i64::try_from(count).ok() != Some(files::open_file_facts(&src).map_err(kept)?.size) {
        return Err("the downloaded file changed while iris read it, so iris did not keep it".to_string());
    }
    let mut chosen: Option<String> = None;
    for name in names {
        if let Some(why) = download_name_refusal(&name) {
            return Err(why);
        }
        // no link at the source is followed, and nothing at the new name is replaced
        let err = match dfd.link(guid, &name) {
            Ok(()) => {
                chosen = Some(name);
                if let Err(e) = dfd.unlink(guid) {
                    if e.kind() != io::ErrorKind::NotFound {
                        // the Python's `os.unlink` raises here and the outer except names it
                        return Err(kept(e));
                    }
                }
                break;
            }
            Err(e) => e,
        };
        if err.kind() == io::ErrorKind::AlreadyExists {
            continue;
        }
        // No hard links here (some network and FAT mounts): rename onto a name that is free.
        match dfd.entry(&name) {
            Ok(_) => continue,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(kept(e)),
        }
        if let Err(e) = dfd.rename(guid, &name) {
            return Err(format!("could not move the download to {dl}/{name} ({} '{guid}' -> '{name}')", os_error_text(&e, None)));
        }
        chosen = Some(name);
        break;
    }
    let Some(chosen) = chosen else {
        return Err("every candidate name for the download was taken, so iris kept it under its GUID name".to_string());
    };
    let placed = dfd.entry(&chosen).map_err(kept)?;
    let held: Entry = files::open_file_facts(&src).map_err(kept)?;
    if placed.identity != held.identity {
        let _ = dfd.remove_file(&chosen);
        return Err(format!("{dl}/{chosen} is not the file that was downloaded, so iris removed it"));
    }
    files::set_open_permission_bits(&src, 0o600).map_err(kept)?;
    let after = files::open_file_facts(&src).map_err(kept)?;
    if after.links != 1 {
        return Err(format!("{dl}/{chosen} has more than one link, so iris will not report it as kept"));
    }
    let hex: String = ctx.finish().as_ref().iter().map(|b| format!("{b:02x}")).collect();
    Ok(Adopted { path: path::separated(&dl, &chosen), name: chosen, bytes: i64::try_from(count).unwrap_or(i64::MAX), sha256: hex })
}

/// `_plain_downloads_dir_fd(artifact_dir)`: a directory fd for `<artifact_dir>/downloads` if it is a real directory there, else `None`. Read only.
fn plain_downloads_dir_fd(artifact_dir: &str) -> Option<HeldDir> {
    artifact_dir_fd(artifact_dir)?.open_dir(DOWNLOADS_DIRNAME).ok()
}

/// A descriptor for the artifact directory itself, opened `O_NOFOLLOW | O_DIRECTORY`, or `None` when it is not a plain directory THERE (a link, a file, missing, not absolute). The reaper acts on
/// what a RECORD names, and a record is a user-writable file: a path that ends in a link was followed by `<artifact_dir>/downloads`, so the link's target lost its own partials (audit
/// 2026-12-07, finding 3; `iris_state::partials` is the same door for the reaper). A trailing slash is dropped first: it makes the kernel follow a link on the last component too.
fn artifact_dir_fd(artifact_dir: &str) -> Option<HeldDir> {
    if !path::is_absolute(artifact_dir) {
        return None;
    }
    let trimmed = path::trim_trailing_separators(artifact_dir);
    HeldDir::open(if trimmed.is_empty() { "/" } else { trimmed }).ok()
}

/// `discard_download(artifact_dir, guid)`: remove `<guid>` and `<guid>.crdownload` from the downloads directory. How many were removed. By name relative to the directory
/// descriptor (a link is unlinked, never followed), only for a name shaped like Chrome's, never failing. A refused or cancelled download leaves nothing behind.
#[must_use]
pub fn discard_download(artifact_dir: &str, guid: &str) -> usize {
    if !guid_ok(guid) {
        return 0;
    }
    let Some(dfd) = plain_downloads_dir_fd(artifact_dir) else { return 0 };
    [guid.to_string(), format!("{guid}{TEMP_SUFFIX}")].iter().filter(|n| dfd.remove_file(n)).count()
}

/// `discard_unadopted(artifact_dir, guids)`: remove what Chrome was writing and iris never named. How many files. `guids` (the GUIDs the session's tracker was told about and has not
/// adopted) is the exact answer: only `<guid>` and `<guid>.crdownload` for each of those are removed, so a file iris named is never taken for a partial whatever it is called.
/// `None` is the one case with no tracker to ask, a session whose owner process is gone (the reaper): it takes only names shaped exactly like Chrome's temp file.
#[must_use]
pub fn discard_unadopted(artifact_dir: &str, guids: Option<&[String]>) -> usize {
    if let Some(guids) = guids {
        return guids.iter().map(|g| discard_download(artifact_dir, g)).sum();
    }
    let Some(dfd) = plain_downloads_dir_fd(artifact_dir) else { return 0 };
    // listed through the descriptor, so the names are those of the directory that was opened and not of whatever the path means a moment later
    let Ok(rd) = dfd.read_dir() else { return 0 };
    rd.flatten().filter_map(|e| e.file_name().into_string().ok()).filter(|n| is_chrome_temp_name(n)).filter(|n| dfd.remove_file(n)).count()
}

/// `remove_empty_downloads_dir(artifact_dir)`: `rmdir` the downloads directory when it holds nothing (the kernel enforces "nothing").
#[must_use]
pub fn remove_empty_downloads_dir(artifact_dir: &str) -> bool {
    let Some(afd) = artifact_dir_fd(artifact_dir) else { return false };
    // Relative to the artifact directory's own descriptor, so a link there removes nothing (and `rmdir` of a link is refused anyway).
    afd.remove_empty_dir(DOWNLOADS_DIRNAME)
}

/// `rel_to_root(path)`: `path` relative to the artifact root when it is inside it, else `None`.
#[must_use]
pub fn rel_to_root(door: &Door, path: &str) -> Option<String> {
    let real = realpath(path).ok()?;
    let root = realpath(&door.artifact_root().ok()?).ok()?;
    if !path::is_within(&real, &root) {
        return None;
    }
    // `os.path.relpath(real, root)`: both are absolute and normalised, `root` is a prefix by components
    let rest = path::rest_below(&real, &root);
    Some(if rest.is_empty() { ".".to_string() } else { rest.to_string() })
}

/// Is `path` a socket, a FIFO or a device? (used by tests that plant one where Chrome's file should be)
#[must_use]
pub fn is_special(path: &str) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| {
        let t = m.file_type();
        files::is_pipe_socket_or_block_device(t) || files::is_character_device(t)
    })
}
