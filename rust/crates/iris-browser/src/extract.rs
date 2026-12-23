//! Contained extraction: what an archive entry is allowed to be, and writing it where it is allowed to go.
//!
//! THE RULE: nothing an archive says can name a place outside the directory it is extracted into, and nothing but a plain file or
//! directory is ever made. Every entry is judged BEFORE any of them is written (so a hostile entry late in the archive is refused
//! while the disk is still untouched), and the destination is a directory this process just created and nobody else can have
//! written in (`install.rs` makes it with mode 0700 inside a private root).
//!
//! Refused, each by name (`Cause`): an absolute path or a drive letter; a `..` or `.` or empty component; a backslash, a NUL, a
//! colon or any control character in a name; a name outside the one top directory the pin names; a symbolic link, a device, a
//! FIFO or a socket (read from the Unix mode, and from the reparse-point attribute of a DOS entry); a duplicate
//! name (and a duplicate that differs only by case, which two names of a case-folding filesystem would make one); a file where an
//! earlier entry made a directory, and the reverse; a depth past 16, a component past 255 bytes, more than 4096 entries, a file
//! past 512 MiB, a total past 1 GiB; and a name that is iris's own receipt. Sizes are enforced twice: the declared sizes are summed
//! first, and the bytes actually produced are counted again while writing (`zip.rs` refuses an entry that inflates past its
//! declaration), so a lying header buys nothing.
//!
//! Written with `create_new` (O_EXCL: never through an existing link, never over an existing file), directories made one level at a
//! time with an `lstat` of each parent first, and permissions SET explicitly: a file is `0755` when the archive's Unix mode has any
//! execute bit and `0644` otherwise; no setuid, setgid or sticky bit survives, and no other owner or group bit is ever carried.

use std::collections::HashSet;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};

use crate::zip::{escape, Archive, Entry, ZipError};

/// The name of iris's own receipt, which no archive may carry.
pub const RECEIPT: &str = "INSTALLED.json";

pub const MAX_ENTRIES: usize = 4096;
pub const MAX_DEPTH: usize = 16;
pub const MAX_COMPONENT: usize = 255;
pub const MAX_FILE_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;

/// The caps, as a value so a test lowers them.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_entries: usize,
    pub max_depth: usize,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits { max_entries: MAX_ENTRIES, max_depth: MAX_DEPTH, max_file_bytes: MAX_FILE_BYTES, max_total_bytes: MAX_TOTAL_BYTES }
    }
}

/// Why an archive was refused. `word` is what the result's `cause` says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub cause: Cause,
    pub reason: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// Not an archive iris reads (malformed, encrypted, ZIP64, an unknown method, a CRC that fails).
    Unreadable,
    /// A name that leaves the extraction directory or is not a plain relative path.
    Traversal,
    /// An absolute path or a drive letter.
    Absolute,
    /// A symbolic link or reparse point.
    Link,
    /// A device, FIFO or socket.
    Special,
    /// Two entries one name makes.
    Duplicate,
    /// A name that clashes with a directory or a file of another entry.
    Conflict,
    /// An entry outside the one top directory.
    TopDir,
    /// Past a cap: entries, depth, a name, a file or the total.
    TooLarge,
    /// The archive did not hold what the pin says it holds, or held iris's own receipt.
    Contents,
    /// The destination could not be written.
    Disk,
}

impl Cause {
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Cause::Unreadable => "unreadable",
            Cause::Traversal => "traversal",
            Cause::Absolute => "absolute-path",
            Cause::Link => "link",
            Cause::Special => "special-file",
            Cause::Duplicate => "duplicate",
            Cause::Conflict => "conflict",
            Cause::TopDir => "outside-top-directory",
            Cause::TooLarge => "too-large",
            Cause::Contents => "contents",
            Cause::Disk => "disk",
        }
    }
}

fn refuse(cause: Cause, reason: impl Into<String>) -> Refusal {
    Refusal { cause, reason: reason.into() }
}

impl From<ZipError> for Refusal {
    fn from(e: ZipError) -> Refusal {
        match &e {
            ZipError::Io(_) => refuse(Cause::Disk, e.to_string()),
            _ => refuse(Cause::Unreadable, e.to_string()),
        }
    }
}

/// What an entry is, once judged.
#[derive(Clone, Debug)]
enum Kind {
    Dir,
    File { executable: bool },
}

/// An entry that passed, with the path under the destination it is written at.
#[derive(Clone, Debug)]
struct Planned {
    index: usize,
    rel: Vec<String>,
    kind: Kind,
    size: u64,
}

/// What an extraction did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub files: usize,
    pub dirs: usize,
    pub bytes: u64,
}

const S_IFMT: u32 = 0o170_000;
const S_IFREG: u32 = 0o100_000;
const S_IFDIR: u32 = 0o040_000;
const S_IFLNK: u32 = 0o120_000;
/// MS-DOS attribute bits an archive made on Windows carries in the low byte of the external attributes.
const DOS_DIRECTORY: u32 = 0x10;
/// The reparse-point bit (a symlink or junction on NTFS), set in the low 16 bits by some Windows archivers.
const DOS_REPARSE: u32 = 0x400;

/// Split a name into its components, or say why it is not a plain relative path.
fn components(name: &str) -> Result<Vec<&str>, Refusal> {
    let shown = escape(name);
    if name.is_empty() {
        return Err(refuse(Cause::Traversal, "an entry with no name"));
    }
    if name.starts_with('/') || name.starts_with('\\') {
        return Err(refuse(Cause::Absolute, format!("an absolute path: {shown}")));
    }
    let bytes = name.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        return Err(refuse(Cause::Absolute, format!("a drive letter: {shown}")));
    }
    for c in name.chars() {
        if c == '\\' {
            return Err(refuse(Cause::Traversal, format!("a backslash in a name (a separator on Windows): {shown}")));
        }
        if c == ':' {
            return Err(refuse(Cause::Traversal, format!("a colon in a name (a drive or a data stream on Windows): {shown}")));
        }
        if c.is_control() || c == '\u{7f}' {
            return Err(refuse(Cause::Traversal, format!("a control character in a name: {shown}")));
        }
    }
    let trimmed = name.strip_suffix('/').unwrap_or(name);
    let mut out = Vec::new();
    for part in trimmed.split('/') {
        match part {
            "" => return Err(refuse(Cause::Traversal, format!("an empty path component: {shown}"))),
            "." | ".." => return Err(refuse(Cause::Traversal, format!("a `.` or `..` component: {shown}"))),
            p if p.len() > MAX_COMPONENT => return Err(refuse(Cause::TooLarge, format!("a path component past {MAX_COMPONENT} bytes: {shown}"))),
            // a trailing dot or space is dropped by Windows, so `x.` and `x` would be one file there
            p if p.ends_with('.') || p.ends_with(' ') => {
                return Err(refuse(Cause::Traversal, format!("a component ending in a dot or a space: {shown}")));
            }
            p => out.push(p),
        }
    }
    Ok(out)
}

/// The type of an entry from the archive's own attributes.
fn kind_of(e: &Entry) -> Result<Kind, Refusal> {
    let shown = escape(&e.name);
    let dir_name = e.is_dir_name();
    if let Some(mode) = e.unix_mode() {
        match mode & S_IFMT {
            S_IFLNK => return Err(refuse(Cause::Link, format!("a symbolic link: {shown}"))),
            S_IFDIR => return Ok(Kind::Dir),
            S_IFREG | 0 => {}
            other => return Err(refuse(Cause::Special, format!("a device, FIFO or socket (mode type {other:o}): {shown}"))),
        }
        if dir_name {
            return Ok(Kind::Dir);
        }
        // a file whose Unix mode says directory-less but whose DOS directory bit is set is still a file we refuse to guess about
        if e.external & DOS_DIRECTORY != 0 {
            return Err(refuse(Cause::Special, format!("an entry both a file and a directory: {shown}")));
        }
        return Ok(Kind::File { executable: mode & 0o111 != 0 });
    }
    if e.external & DOS_REPARSE != 0 {
        return Err(refuse(Cause::Link, format!("a reparse point: {shown}")));
    }
    if dir_name || e.external & DOS_DIRECTORY != 0 {
        return Ok(Kind::Dir);
    }
    Ok(Kind::File { executable: false })
}

/// Judge every entry. `top` is the one directory all of them sit under.
fn plan<R: Read + Seek>(archive: &Archive<R>, top: &str, limits: &Limits) -> Result<Vec<Planned>, Refusal> {
    let entries = archive.entries();
    if entries.len() > limits.max_entries {
        return Err(refuse(Cause::TooLarge, format!("{} entries, more than the {} iris extracts", entries.len(), limits.max_entries)));
    }
    let mut seen: HashSet<Vec<String>> = HashSet::new();
    let mut folded: HashSet<Vec<String>> = HashSet::new();
    let mut dirs: HashSet<Vec<String>> = HashSet::new();
    let mut files: HashSet<Vec<String>> = HashSet::new();
    let mut total: u64 = 0;
    let mut out = Vec::with_capacity(entries.len());
    for (index, e) in entries.iter().enumerate() {
        let parts = components(&e.name)?;
        let shown = escape(&e.name);
        if parts[0] != top {
            return Err(refuse(Cause::TopDir, format!("{shown} is not under {top}/")));
        }
        let kind = kind_of(e)?;
        let rel: Vec<String> = parts[1..].iter().map(|s| (*s).to_string()).collect();
        if rel.len() + 1 > limits.max_depth {
            return Err(refuse(Cause::TooLarge, format!("a path deeper than {} levels: {shown}", limits.max_depth)));
        }
        if rel.is_empty() {
            // the top directory's own entry
            if !matches!(kind, Kind::Dir) {
                return Err(refuse(Cause::Conflict, format!("{top} is a file in the archive")));
            }
            continue;
        }
        if rel.len() == 1 && rel[0] == RECEIPT {
            return Err(refuse(Cause::Contents, format!("the archive carries iris's own receipt name, {RECEIPT}")));
        }
        let key: Vec<String> = rel.iter().map(|s| s.to_lowercase()).collect();
        if !seen.insert(rel.clone()) {
            return Err(refuse(Cause::Duplicate, format!("{shown} appears twice")));
        }
        if !folded.insert(key.clone()) {
            return Err(refuse(Cause::Duplicate, format!("{shown} differs from another entry only by case")));
        }
        // every ancestor is a directory, and no entry is both
        for depth in 1..rel.len() {
            let ancestor = rel[..depth].to_vec();
            if files.contains(&ancestor) {
                return Err(refuse(Cause::Conflict, format!("{shown} sits inside a path an earlier entry made a file")));
            }
            dirs.insert(ancestor);
        }
        match kind {
            Kind::Dir => {
                if files.contains(&rel) {
                    return Err(refuse(Cause::Conflict, format!("{shown} is a directory where an earlier entry made a file")));
                }
                dirs.insert(rel.clone());
            }
            Kind::File { .. } => {
                if dirs.contains(&rel) {
                    return Err(refuse(Cause::Conflict, format!("{shown} is a file where an earlier entry made a directory")));
                }
                files.insert(rel.clone());
            }
        }
        if let Kind::File { .. } = kind {
            if e.size > limits.max_file_bytes {
                return Err(refuse(Cause::TooLarge, format!("{shown} declares {} bytes, past the {} a file may be", e.size, limits.max_file_bytes)));
            }
            total = total.saturating_add(e.size);
            if total > limits.max_total_bytes {
                return Err(refuse(Cause::TooLarge, format!("the archive declares more than the {} bytes iris extracts in all", limits.max_total_bytes)));
            }
        }
        let size = if matches!(kind, Kind::File { .. }) { e.size } else { 0 };
        out.push(Planned { index, rel, kind, size });
    }
    Ok(out)
}

fn lstat_dir(path: &Path) -> Result<(), Refusal> {
    let meta = fs::symlink_metadata(path).map_err(|e| refuse(Cause::Disk, format!("could not inspect {}: {e}", path.display())))?;
    if meta.file_type().is_dir() {
        Ok(())
    } else {
        Err(refuse(Cause::Conflict, format!("{} is not a plain directory", path.display())))
    }
}

/// Make `dest/rel[..n]` one level at a time, never following anything: each parent is `lstat`ed first.
fn make_dirs(dest: &Path, rel: &[String]) -> Result<PathBuf, Refusal> {
    let mut path = dest.to_path_buf();
    lstat_dir(&path)?;
    for part in rel {
        path.push(part);
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_dir() => {}
            Ok(_) => return Err(refuse(Cause::Conflict, format!("{} exists and is not a plain directory", path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut b = DirBuilder::new();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    b.mode(0o755);
                }
                b.create(&path).map_err(|e| refuse(Cause::Disk, format!("could not make {}: {e}", path.display())))?;
            }
            Err(e) => return Err(refuse(Cause::Disk, format!("could not inspect {}: {e}", path.display()))),
        }
    }
    Ok(path)
}

#[cfg(unix)]
fn create_file(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    // O_EXCL | O_NOFOLLOW: never through an existing name, whatever it is
    OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(path)
}

#[cfg(not(unix))]
fn create_file(path: &Path) -> std::io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

#[cfg(unix)]
fn set_mode(path: &Path, executable: bool) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(if executable { 0o755 } else { 0o644 }))
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _executable: bool) -> std::io::Result<()> {
    Ok(())
}

/// Extract every entry of `archive` under `dest` (an existing, empty directory this process made), judging all of them first.
pub fn extract<R: Read + Seek>(archive: &mut Archive<R>, dest: &Path, top: &str, limits: &Limits) -> Result<Report, Refusal> {
    let planned = plan(archive, top, limits)?;
    let mut report = Report::default();
    let mut written_total: u64 = 0;
    for item in &planned {
        match item.kind {
            Kind::Dir => {
                make_dirs(dest, &item.rel)?;
                report.dirs += 1;
            }
            Kind::File { executable } => {
                let (parent, leaf) = item.rel.split_at(item.rel.len() - 1);
                let dir = make_dirs(dest, parent)?;
                let path = dir.join(&leaf[0]);
                let mut file = create_file(&path).map_err(|e| refuse(Cause::Disk, format!("could not create {}: {e}", path.display())))?;
                let mut produced: u64 = 0;
                let limit = item.size;
                let max_total = limits.max_total_bytes;
                let result = archive.read_entry(item.index, &mut |bytes| {
                    produced += bytes.len() as u64;
                    // the bytes ACTUALLY produced, against the declaration and the total, whatever the header said
                    if produced > limit || written_total + produced > max_total {
                        return Err(std::io::Error::other("an entry produced more bytes than it declared"));
                    }
                    file.write_all(bytes)
                });
                if let Err(e) = result {
                    return Err(Refusal::from(e));
                }
                written_total += produced;
                file.flush().map_err(|e| refuse(Cause::Disk, format!("could not write {}: {e}", path.display())))?;
                drop(file);
                set_mode(&path, executable).map_err(|e| refuse(Cause::Disk, format!("could not set the mode of {}: {e}", path.display())))?;
                report.files += 1;
                report.bytes += produced;
            }
        }
    }
    Ok(report)
}

/// A file the pin names must have been extracted as a plain, executable-on-Unix file. Reads nothing of it.
pub fn check_binary(dest: &Path, binary: &str) -> Result<PathBuf, Refusal> {
    let path = dest.join(binary);
    let meta = fs::symlink_metadata(&path).map_err(|_| refuse(Cause::Contents, format!("the archive did not hold {binary}")))?;
    if !meta.file_type().is_file() {
        return Err(refuse(Cause::Contents, format!("{binary} is not a plain file")));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return Err(refuse(Cause::Contents, format!("{binary} is not executable: the archive did not mark it so")));
        }
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_relative_names_pass_and_every_escape_is_refused_by_name() {
        assert_eq!(components("top/a/b.txt").unwrap(), vec!["top", "a", "b.txt"]);
        assert_eq!(components("top/dir/").unwrap(), vec!["top", "dir"]);
        let bad = [
            ("/etc/passwd", Cause::Absolute),
            ("\\windows\\x", Cause::Absolute),
            ("C:/x", Cause::Absolute),
            ("c:x", Cause::Absolute),
            ("top/../x", Cause::Traversal),
            ("top/./x", Cause::Traversal),
            ("top//x", Cause::Traversal),
            ("top/a\\b", Cause::Traversal),
            ("top/a:b", Cause::Traversal),
            ("top/a\u{0}b", Cause::Traversal),
            ("top/a\nb", Cause::Traversal),
            ("top/x.", Cause::Traversal),
            ("top/x ", Cause::Traversal),
            ("", Cause::Traversal),
        ];
        for (name, cause) in bad {
            assert_eq!(components(name).unwrap_err().cause, cause, "{name:?}");
        }
        let long = format!("top/{}", "a".repeat(256));
        assert_eq!(components(&long).unwrap_err().cause, Cause::TooLarge);
    }
}
