//! `iris browser install`: download the one pinned archive, verify it against the SHA-256 compiled into the binary, extract it
//! contained, and move it into place in one rename. Nothing is installed unless every step held, and a failure at any step leaves
//! no directory behind. The staging directory is removed on every ordinary exit, a panic included, by its guard. A process that is
//! KILLED (Ctrl-C, SIGTERM, SIGKILL, a power cut) cannot run a guard, so every install starts by sweeping the staging directories an
//! earlier one abandoned (`sweep_abandoned`): each live install holds an exclusive lock on a file inside its own, and only a staging
//! directory this user owns whose lock nobody holds is removed.
//!
//! THE ORDER IS THE CONTRACT:
//!
//! 0. the directories above the install root are judged by the layout-trust rule (`trust::ancestors_problem`), and a root under one the
//!    rule rejects is refused up front (`refused:install-failed`, cause `untrusted-root`) with nothing downloaded or made;
//! 1. the pin names the archive (`pin::build_for`: a platform with no verified pin never gets here);
//! 2. an already complete install is reported and nothing is downloaded (`already-installed`): the download is only ever made
//!    because a human ran this verb and there is nothing to run yet;
//! 3. a private staging directory (mode 0700) is made inside the install root, and the archive is downloaded into a file in it,
//!    every byte passing through the SHA-256 and a size cap as it is written;
//! 4. the digest is compared with the pin's, in full, BEFORE the archive is opened. A mismatch is `refused:hash-mismatch` and
//!    the bytes are deleted unread: a tampered archive is never parsed, never extracted, never executed;
//! 5. the archive is extracted by `extract.rs` into `staging/tree`, every entry judged before any is written;
//! 6. the binary the pin names must exist there as a plain executable file (and, when the pin records the binary's own SHA-256, match
//!    it); iris's receipt, which records that binary's SHA-256, is written beside it;
//! 7. `staging/tree` is renamed to `<root>/<version>/<platform>`. The rename is the install: before it nothing is at the final
//!    name, after it everything is. A second installer that lost the race finds the first one's complete install and says so.
//!
//! This module executes nothing it downloaded. Running the new binary (`--version`) is a separate, later step the caller takes.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ring::digest::{Context, SHA256};

use crate::extract::{self, Cause, Limits, RECEIPT};
use crate::fetch::{Fetch, FetchError};
use crate::pin::{Build, CHROME_VERSION};
use crate::zip::Archive;

/// What the install said.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// `installed`, `already-installed`, or one of the `refused:*` words (`refused:hash-mismatch`, `refused:download-failed`,
    /// `refused:bad-archive`, `refused:install-failed`). The two platform refusals come from `pin::build_for`.
    pub state: &'static str,
    pub reason: String,
    /// What went wrong, in a word (`traversal`, `link`, `status`, `connect`, ...), for a refusal that has one.
    pub cause: Option<String>,
    /// The browser binary, when there is one.
    pub binary: Option<PathBuf>,
}

pub const INSTALLED: &str = "installed";
pub const ALREADY_INSTALLED: &str = "already-installed";
pub const HASH_MISMATCH: &str = "refused:hash-mismatch";
pub const DOWNLOAD_FAILED: &str = "refused:download-failed";
pub const BAD_ARCHIVE: &str = "refused:bad-archive";
pub const INSTALL_FAILED: &str = "refused:install-failed";

impl Outcome {
    fn refused(state: &'static str, cause: impl Into<String>, reason: impl Into<String>) -> Outcome {
        Outcome { state, reason: reason.into(), cause: Some(cause.into()), binary: None }
    }

    /// Did the browser end up installed (now, or before)?
    #[must_use]
    pub fn ok(&self) -> bool {
        self.state == INSTALLED || self.state == ALREADY_INSTALLED
    }
}

/// `iris`'s receipt text for a build: exact bytes, so reading one back is a byte comparison and not a parse. It records the SHA-256 of
/// the installed binary, so `installed_for_use` (P8-27) can check what it is about to execute against what was verified.
#[must_use]
pub fn receipt_text(version: &str, build: &Build, binary_sha256: &str) -> String {
    format!(
        "{{\"format\": 1, \"version\": \"{version}\", \"platform\": \"{}\", \"archive_sha256\": \"{}\", \"binary\": \"{}\", \"binary_sha256\": \"{binary_sha256}\"}}\n",
        build.platform, build.sha256, build.binary
    )
}

/// The `binary_sha256` a receipt text records, when it has the shape of one (64 lower-case hex digits).
fn recorded_binary_hash(text: &str) -> Option<&str> {
    let rest = &text[text.find("\"binary_sha256\": \"")? + "\"binary_sha256\": \"".len()..];
    let h = rest.get(..64)?;
    h.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)).then_some(h)
}

/// Where a build is installed under the root.
#[must_use]
pub fn final_dir(root: &Path, version: &str, build: &Build) -> PathBuf {
    root.join(version).join(build.platform)
}

/// The installed binary of `build`, when a complete install of exactly this build is there AND the tree can be trusted
/// (`trust::tree_problem`: owned by this user or root, nothing world-writable, no link): the directory is a real directory, its receipt
/// is byte-for-byte the one this build writes (with the binary hash it records, equal to the pin's when the pin has one), and the binary
/// is a plain executable file. Hashes nothing (a diagnostic stays cheap); a half-extracted tree cannot pass because the tree only ever
/// appears by rename. Used for discovery only in `discover::Mode::Installed`: see `discover.rs`; [`installed_for_use`] adds the hash check.
#[must_use]
pub fn installed_binary(root: &Path, version: &str, build: &Build) -> Option<PathBuf> {
    installed_binary_with(root, version, build, true)
}

/// [`installed_binary`] with the shielding rule of `trust` switched off when `honour_shield` is false (a test cannot choose where its
/// temporary directory is, so it cannot rely on a world-writable bit being a problem there).
#[must_use]
pub fn installed_binary_with(root: &Path, version: &str, build: &Build, honour_shield: bool) -> Option<PathBuf> {
    let dir = final_dir(root, version, build);
    if !fs::symlink_metadata(&dir).ok()?.file_type().is_dir() {
        return None;
    }
    if crate::trust::tree_problem_with(&dir, honour_shield).is_some() {
        return None;
    }
    let receipt = dir.join(RECEIPT);
    if !fs::symlink_metadata(&receipt).ok()?.file_type().is_file() {
        return None;
    }
    let mut text = String::new();
    File::open(&receipt).ok()?.take(4096).read_to_string(&mut text).ok()?;
    let recorded = recorded_binary_hash(&text)?;
    if text != receipt_text(version, build, recorded) || build.binary_sha256.is_some_and(|pinned| pinned != recorded) {
        return None;
    }
    extract::check_binary(&dir, build.binary).ok()
}

/// What using the installed build comes to, decided at the moment of use (P8-27).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Use {
    /// A complete, trusted install whose binary hashes to what its receipt recorded: the path to run.
    Ready(PathBuf),
    /// Nothing is installed for this build (no directory at all).
    NotInstalled,
    /// Something IS there and is not usable: an incomplete or untrusted tree, or a binary that no longer hashes to its receipt. A named
    /// refusal and never a quiet fall through to another browser (invariant I-2).
    Refused(String),
}

/// [`installed_binary`], plus the check that makes it safe to EXECUTE: the SHA-256 of the binary now, against the one its receipt recorded at
/// install (and the pin's, when the pin has one). The install-time check proves what was put down; this proves it is still what is run.
/// Hashes the whole binary (a few hundred milliseconds), once per launch.
#[must_use]
pub fn installed_for_use(root: &Path, version: &str, build: &Build) -> Use {
    installed_for_use_with(root, version, build, true)
}

/// [`installed_for_use`] with the shielding rule of `trust` switched off when `honour_shield` is false (a test's temporary directory).
#[must_use]
pub fn installed_for_use_with(root: &Path, version: &str, build: &Build, honour_shield: bool) -> Use {
    let dir = final_dir(root, version, build);
    if fs::symlink_metadata(&dir).is_err() {
        return Use::NotInstalled;
    }
    let Some(binary) = installed_binary_with(root, version, build, honour_shield) else {
        return Use::Refused(format!(
            "the browser installed at {} is not a complete, trusted install of chrome-headless-shell {version} (its receipt, its owner or its permissions are wrong): run `iris browser install` to replace it, or point IRIS_CHROME at a browser",
            dir.display()
        ));
    };
    let mut text = String::new();
    let recorded = File::open(dir.join(RECEIPT))
        .ok()
        .and_then(|f| f.take(4096).read_to_string(&mut text).ok())
        .and_then(|_| recorded_binary_hash(&text).map(str::to_string));
    let Some(recorded) = recorded else {
        return Use::Refused(format!("the receipt of the browser installed at {} could not be read", dir.display()));
    };
    match file_sha256(&binary) {
        Ok(now) if now == recorded => Use::Ready(binary),
        Ok(now) => Use::Refused(format!(
            "the installed browser {} hashes to {now}, not the {recorded} its install receipt recorded: it has changed since it was installed, so iris will not run it (run `iris browser install` to replace it)",
            binary.display()
        )),
        Err(e) => Use::Refused(format!("the installed browser {} could not be read to check its hash ({e})", binary.display())),
    }
}

/// The directories of the install root that did not exist and this install made, removed again (deepest first, and only while empty)
/// unless the install went through: a refusal leaves the filesystem as it found it, not a tidy empty `iris/browser` tree.
struct MadeRoot {
    made: Vec<PathBuf>,
    keep: bool,
}

impl MadeRoot {
    /// What of `root` is missing now, shallowest first.
    fn missing(root: &Path) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = Vec::new();
        let mut at = root.to_path_buf();
        while fs::symlink_metadata(&at).is_err() {
            out.push(at.clone());
            if !at.pop() {
                break;
            }
        }
        out.reverse();
        out
    }
}

impl Drop for MadeRoot {
    fn drop(&mut self) {
        if !self.keep {
            for dir in self.made.iter().rev() {
                // `remove_dir` only removes an empty directory, so nothing another process put there can be lost
                let _ = fs::remove_dir(dir);
            }
        }
    }
}

/// A directory this process made and removes on drop, whatever happens. The path is exactly the one `create_dir` was given.
struct Staging {
    path: PathBuf,
    _lock: File,
}

impl Staging {
    fn make(root: &Path) -> std::io::Result<Staging> {
        let pid = std::process::id();
        let mut last = None;
        for attempt in 0..8u32 {
            let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
            let path = root.join(format!("{STAGING_PREFIX}{pid}-{nanos:08x}-{attempt}"));
            let mut b = DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                b.mode(0o700);
            }
            match b.create(&path) {
                Ok(()) => {
                    // this install's claim on the directory: an exclusive lock on a file inside it, held until the guard drops (or the
                    // process dies, which is the point: the kernel releases it)
                    let held = private_file(&path.join(HELD)).and_then(|f| f.try_lock().map(|()| f).map_err(|e| std::io::Error::other(e.to_string())));
                    return match held {
                        Ok(f) => Ok(Staging { path, _lock: f }),
                        Err(e) => {
                            let _ = fs::remove_dir_all(&path);
                            Err(e)
                        }
                    };
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last = Some(e),
                Err(e) => return Err(e),
            }
        }
        Err(last.unwrap_or_else(|| std::io::Error::other("could not name a staging directory")))
    }
}

/// The name every staging directory starts with, and the file inside it whose lock says an install is alive.
pub const STAGING_PREFIX: &str = ".staging-";
const HELD: &str = ".held";
/// A staging directory younger than this is never swept: the window between its `mkdir` and its lock is a few microseconds, and this
/// keeps a sweep from ever racing an install that has only just begun.
const SWEEP_MIN_AGE: std::time::Duration = std::time::Duration::from_secs(5);
/// A staging directory with NO lock file (a process killed in that window) is swept only after this long.
const SWEEP_NO_LOCK_AGE: std::time::Duration = std::time::Duration::from_secs(60);

/// Remove the staging directories an earlier install abandoned (it was killed: a guard cannot run on SIGINT, SIGTERM or SIGKILL).
/// A directory is removed only when ALL of these hold: it is a direct child of `root` named `.staging-*`; it is a real directory (never
/// a symbolic link, which is left alone and never followed) owned by this user; it is older than [`SWEEP_MIN_AGE`]; and nobody holds
/// the lock on its `.held` file (a live install does, and the kernel drops it when that process dies). A name, a pid in a name, or a
/// start time is never what decides: an install that holds the lock is live whatever it is called. Returns how many were removed.
#[cfg(unix)]
pub fn sweep_abandoned(root: &Path) -> usize {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    // SAFETY: `geteuid` takes no argument and cannot fail.
    let me = unsafe { libc::geteuid() };
    let Ok(entries) = fs::read_dir(root) else { return 0 };
    let mut removed = 0;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !name.starts_with(STAGING_PREFIX) || name.contains('/') {
            continue;
        }
        let path = root.join(name);
        let Ok(meta) = fs::symlink_metadata(&path) else { continue };
        if !meta.file_type().is_dir() || meta.uid() != me {
            continue;
        }
        let age = meta.modified().ok().and_then(|m| SystemTime::now().duration_since(m).ok()).unwrap_or_default();
        if age < SWEEP_MIN_AGE {
            continue;
        }
        let held = fs::OpenOptions::new().read(true).write(true).custom_flags(libc::O_NOFOLLOW).open(path.join(HELD));
        let abandoned = match held {
            Ok(f) => f.try_lock().is_ok(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => age >= SWEEP_NO_LOCK_AGE,
            Err(_) => false,
        };
        if abandoned && fs::remove_dir_all(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

#[cfg(not(unix))]
pub fn sweep_abandoned(_root: &Path) -> usize {
    0
}

impl Drop for Staging {
    fn drop(&mut self) {
        // `remove_dir_all` does not follow a symlink it meets, so a link planted inside (there is none: the tree is made by us
        // with O_EXCL and no link entry is ever extracted) would be removed, not followed. The lock goes with the file.
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Lower-case hex SHA-256 of a file, read in 1 MiB pieces.
fn file_sha256(path: &Path) -> std::io::Result<String> {
    let mut f = File::open(path)?;
    let mut ctx = Context::new(&SHA256);
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n]);
    }
    Ok(hex(ctx.finish().as_ref()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A writer that stores a download, counts it and hashes it as it goes, and refuses to go past `cap`.
struct Download {
    file: File,
    digest: Context,
    written: u64,
    cap: u64,
}

impl Write for Download {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.written + buf.len() as u64 > self.cap {
            return Err(std::io::Error::other("the download is longer than the pin says"));
        }
        self.file.write_all(buf)?;
        self.digest.update(buf);
        self.written += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

#[cfg(unix)]
fn private_file(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(path)
}

#[cfg(not(unix))]
fn private_file(path: &Path) -> std::io::Result<File> {
    OpenOptions::new().read(true).write(true).create_new(true).open(path)
}

fn failed(state: &'static str, cause: &str, reason: String) -> Outcome {
    Outcome::refused(state, cause, reason)
}

/// Install `build` (version `version`) under `root`, fetching with `fetch`. Never panics on a hostile download and never leaves
/// anything but a complete install, or nothing, behind.
pub fn install(root: &Path, version: &str, build: &Build, fetch: &dyn Fetch, limits: &Limits) -> Outcome {
    install_with(root, version, build, fetch, limits, true)
}

/// [`install`] with the shielding rule of `trust` switched off when `honour_shield` is false (for a test, which cannot choose where its
/// temporary directory is).
pub fn install_with(root: &Path, version: &str, build: &Build, fetch: &dyn Fetch, limits: &Limits, honour_shield: bool) -> Outcome {
    if !root.is_absolute() {
        return failed(INSTALL_FAILED, "root", format!("the install directory {} is not an absolute path", root.display()));
    }
    // THE TRUST RULE IS JUDGED BEFORE ANYTHING IS MADE OR WRITTEN. A tree under a directory the rule rejects would be installed and then never
    // accepted (`installed_binary` says no, and the next run loops on "exists and is not a complete install"), so it is refused up front.
    if let Some(why) = crate::trust::ancestors_problem(&final_dir(root, version, build), honour_shield) {
        return failed(
            INSTALL_FAILED,
            "untrusted-root",
            format!("iris will not install under {}: {why}; point XDG_DATA_HOME (or HOME) at a directory only you can write. Nothing was downloaded or installed", root.display()),
        );
    }
    // first of all, before even an already-complete install is reported: whatever a killed install left is swept every time
    sweep_abandoned(root);
    if let Some(binary) = installed_binary(root, version, build) {
        return Outcome {
            state: ALREADY_INSTALLED,
            reason: format!("chrome-headless-shell {version} for {} is already installed; nothing was downloaded", build.platform),
            cause: None,
            binary: Some(binary),
        };
    }
    let dest = final_dir(root, version, build);
    if fs::symlink_metadata(&dest).is_ok() {
        return failed(
            INSTALL_FAILED,
            "exists",
            format!("{} exists and is not a complete install of this build; iris will not write over it (remove it and run this again)", dest.display()),
        );
    }
    let mut made_root = MadeRoot { made: MadeRoot::missing(&dest), keep: false };
    let mut b = DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    if let Err(e) = b.create(root) {
        return failed(INSTALL_FAILED, "root", format!("could not make the install directory {}: {e}", root.display()));
    }
    let staging = match Staging::make(root) {
        Ok(s) => s,
        Err(e) => return failed(INSTALL_FAILED, "staging", format!("could not make a staging directory in {}: {e}", root.display())),
    };

    // 3. download, hashing as it is written
    let archive_path = staging.path.join("archive.zip");
    let file = match private_file(&archive_path) {
        Ok(f) => f,
        Err(e) => return failed(INSTALL_FAILED, "staging", format!("could not create {}: {e}", archive_path.display())),
    };
    let mut sink = Download { file, digest: Context::new(&SHA256), written: 0, cap: build.bytes };
    if let Err(e) = fetch.get(build.url, build.bytes, &mut sink) {
        return failed(DOWNLOAD_FAILED, e.cause(), format!("could not download {}: {e}", build.url));
    }
    if sink.written != build.bytes {
        let e = FetchError::Short { got: sink.written, want: build.bytes };
        return failed(DOWNLOAD_FAILED, e.cause(), format!("could not download {}: {e}", build.url));
    }
    let Download { mut file, digest, .. } = sink;
    let actual = hex(digest.finish().as_ref());

    // 4. the hash, in full, before the archive is opened
    if actual != build.sha256 {
        return failed(
            HASH_MISMATCH,
            "sha256",
            format!(
                "the download's SHA-256 is {actual}, not the {} compiled into iris for {}: nothing was installed and the download was deleted unread",
                build.sha256, build.platform
            ),
        );
    }

    // 5. extract, contained
    if file.seek(SeekFrom::Start(0)).is_err() {
        return failed(INSTALL_FAILED, "staging", "could not re-read the download".to_string());
    }
    let mut archive = match Archive::open(file) {
        Ok(a) => a,
        Err(e) => {
            let r = extract::Refusal::from(e);
            return failed(BAD_ARCHIVE, r.cause.word(), format!("the archive is not one iris extracts: {}", r.reason));
        }
    };
    let tree = staging.path.join("tree");
    let mut tb = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        tb.mode(0o755);
    }
    if let Err(e) = tb.create(&tree) {
        return failed(INSTALL_FAILED, "staging", format!("could not make {}: {e}", tree.display()));
    }
    if let Err(r) = extract::extract(&mut archive, &tree, build.top_dir, limits) {
        let state = if r.cause == Cause::Disk { INSTALL_FAILED } else { BAD_ARCHIVE };
        return failed(state, r.cause.word(), format!("{}: nothing was installed", r.reason));
    }

    // 6. the binary, and the receipt
    if let Err(r) = extract::check_binary(&tree, build.binary) {
        return failed(BAD_ARCHIVE, r.cause.word(), format!("{}: nothing was installed", r.reason));
    }
    let binary_hash = match file_sha256(&tree.join(build.binary)) {
        Ok(h) => h,
        Err(e) => return failed(INSTALL_FAILED, "receipt", format!("could not read the extracted browser to record its hash: {e}")),
    };
    if let Some(pinned) = build.binary_sha256 {
        if pinned != binary_hash {
            return failed(
                BAD_ARCHIVE,
                "contents",
                format!("the extracted {} hashes to {binary_hash}, not the {pinned} the pin records for it: nothing was installed", build.binary),
            );
        }
    }
    let receipt = tree.join(RECEIPT);
    let wrote = private_file(&receipt).and_then(|mut f| {
        f.write_all(receipt_text(version, build, &binary_hash).as_bytes())?;
        f.flush()
    });
    if let Err(e) = wrote {
        return failed(INSTALL_FAILED, "receipt", format!("could not write the receipt {}: {e}", receipt.display()));
    }

    // 7. the rename is the install
    if let Some(parent) = dest.parent() {
        let mut pb = DirBuilder::new();
        pb.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            pb.mode(0o700);
        }
        if let Err(e) = pb.create(parent) {
            return failed(INSTALL_FAILED, "rename", format!("could not make {}: {e}", parent.display()));
        }
    }
    if let Err(e) = fs::rename(&tree, &dest) {
        // lost a race to another installer of the same build: its complete install is the answer
        if let Some(binary) = installed_binary(root, version, build) {
            made_root.keep = true;
            return Outcome {
                state: ALREADY_INSTALLED,
                reason: format!("another iris installed chrome-headless-shell {version} for {} while this one downloaded; its install is used", build.platform),
                cause: None,
                binary: Some(binary),
            };
        }
        return failed(INSTALL_FAILED, "rename", format!("could not move the extracted browser into {}: {e}", dest.display()));
    }
    made_root.keep = true;
    let binary = dest.join(build.binary);
    Outcome {
        state: INSTALLED,
        reason: format!("installed chrome-headless-shell {version} for {} at {}, verified against the SHA-256 compiled into iris", build.platform, dest.display()),
        cause: None,
        binary: Some(binary),
    }
}

/// The version every pinned build is.
#[must_use]
pub fn pinned_version() -> &'static str {
    CHROME_VERSION
}
