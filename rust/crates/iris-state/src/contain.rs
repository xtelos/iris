//! Containment and the validated delete (SPEC I-4): never delete a path taken from a state file without containing it.
//!
//! A registry is user-writable and outlives reboots, so `"user_data_dir": "/home/me"` is one hand-edit away from the worst
//! bug in the repository. The frozen Python guards it with a predicate (`session._contained_profile_dir`) that a caller
//! must remember to call, then deletes with a string the predicate did not see (the divergence that cost a review, gotcha
//! "validate one string and delete another"). Here the rule is the type:
//!
//! * a path is judged as TEXT, by component, after [`normpath`] (`os.path.normpath`, which is textual: it erases `a/..`
//!   whatever `a` is on disk);
//! * the judgement returns a TOKEN ([`ContainedProfileDir`], [`ContainedArtifactDir`]) holding the NORMALISED string, and
//!   the only delete functions ([`remove_profile_dir`], [`remove_empty_artifact_dir`]) take a token, never a string, so the
//!   string that was validated is the string that is deleted and an unvalidated path cannot reach a delete (see the
//!   `compile_fail` examples below);
//! * the token has no public constructor and private fields, so nothing outside this module can mint one.
//!
//! What a delete refuses, on top of the judgement: a leaf that is a symlink, or not a directory (the check and the delete
//! both act on the normalised string, and `std::fs::remove_dir_all` removes a link's own entry and never follows one, which
//! is what keeps `/tmp/iris-session-EVIL -> /home/me` and a link inside a profile directory harmless).
//!
//! POSIX path text only: the Windows form (drive letters, `\`, case folding, junctions) is the Windows row's (P8-25), and the
//! crate does not compile there, so this module cannot be reached with text it would judge wrongly.
//!
//! ```compile_fail
//! // An unvalidated string cannot be deleted: the function takes a token, not a path.
//! iris_state::contain::remove_profile_dir("/home/me");
//! ```
//!
//! ```compile_fail
//! // A token cannot be built by hand: its field is private and there is no constructor.
//! let t = iris_state::contain::ContainedProfileDir { path: String::from("/home/me") };
//! ```
//!
//! ```compile_fail
//! // An artifact token is not a profile token: a delete takes the kind it was judged as.
//! fn f(t: iris_state::contain::ContainedArtifactDir) { iris_state::contain::remove_profile_dir(&t); }
//! ```

use std::fs;
use std::path::Path;

/// Prefix every session's chrome profile directory carries (`session._PROFILE_PREFIX`). Half of what a delete accepts.
pub const PROFILE_PREFIX: &str = "iris-session-";

/// `posixpath.normpath`: collapse `//`, `.` and `a/..` textually. A path that normalises to nothing is `"."`; exactly two
/// leading slashes are kept (POSIX), one or three or more are one.
#[must_use]
pub fn normpath(path: &str) -> String {
    if path.is_empty() {
        return ".".to_string();
    }
    let initial = if path.starts_with("//") && !path.starts_with("///") {
        2
    } else if path.starts_with('/') {
        1
    } else {
        0
    };
    let mut comps: Vec<&str> = Vec::new();
    for comp in path.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp != ".." || (initial == 0 && comps.is_empty()) || comps.last() == Some(&"..") {
            comps.push(comp);
        } else if !comps.is_empty() {
            comps.pop();
        }
    }
    let joined = comps.join("/");
    let out = format!("{}{}", "/".repeat(initial), joined);
    if out.is_empty() { ".".to_string() } else { out }
}

/// `posixpath.basename`.
#[must_use]
pub fn basename(path: &str) -> &str {
    &path[path.rfind('/').map_or(0, |i| i + 1)..]
}

/// `posixpath.dirname`.
#[must_use]
pub fn dirname(path: &str) -> String {
    let head = &path[..path.rfind('/').map_or(0, |i| i + 1)];
    if !head.is_empty() && head.bytes().any(|b| b != b'/') {
        head.trim_end_matches('/').to_string()
    } else {
        head.to_string()
    }
}

/// `os.path.join(a, b)` for a `b` that is a plain name: `a` alone when `a` is empty, no doubled slash.
#[must_use]
pub fn join(a: &str, name: &str) -> String {
    if a.is_empty() {
        name.to_string()
    } else if a.ends_with('/') {
        format!("{a}{name}")
    } else {
        format!("{a}/{name}")
    }
}

/// Why a path was not contained.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Empty. (A NUL is judged as the text it is, as the Python judges it, so the two agree about which records confirm; the
    /// delete is where a NUL stops, because no system call takes one.)
    NotAPath,
    /// Not directly inside the directory it must be inside.
    WrongParent,
    /// The name does not carry iris's prefix.
    WrongName,
    /// A live record in the same registry stands on this directory, so a dropped record may not delete it.
    InUse,
    /// Not a session id iris mints (`s` and digits).
    BadSessionId,
}

/// The system temp directory, as text, normalised. The only thing a profile directory may sit directly inside.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TempRoot(String);

impl TempRoot {
    /// `None` unless `path` is absolute and holds no NUL. `tempfile.gettempdir()` is always absolute, and a relative temp root
    /// would make every "contained" profile directory relative to whatever directory the reaper happens to run in, and the delete
    /// RECURSIVE there.
    #[must_use]
    pub fn new(path: &str) -> Option<TempRoot> {
        if !path.starts_with('/') || path.contains('\0') {
            return None;
        }
        Some(TempRoot(normpath(path)))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The directory per-session artifact directories live in, as text, normalised.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactsRoot(String);

impl ArtifactsRoot {
    /// `session.artifacts_root()`: `artifacts/` beside the sessions file.
    #[must_use]
    pub fn beside(sessions_file: &str) -> ArtifactsRoot {
        ArtifactsRoot(normpath(&join(&dirname(sessions_file), "artifacts")))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A profile directory that is directly inside the temp root and named like one iris made, as the NORMALISED string.
/// Built only by [`contain_profile_dir`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContainedProfileDir {
    path: String,
}

impl ContainedProfileDir {
    /// The validated, normalised path: the exact string a delete acts on.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.path
    }
}

/// A session's artifact directory: directly inside the artifacts root, named by the session's own id. Built only by
/// [`contain_artifact_dir`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContainedArtifactDir {
    path: String,
}

impl ContainedArtifactDir {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.path
    }
}

/// `session._contained_profile_dir`, as a token: BOTH checks, each on the normalised text (the parent equal to the temp
/// root by component, the name starting with [`PROFILE_PREFIX`], case-sensitively).
pub fn contain_profile_dir(raw: &str, tmp: &TempRoot) -> Result<ContainedProfileDir, Refusal> {
    if raw.is_empty() {
        return Err(Refusal::NotAPath);
    }
    let norm = normpath(raw);
    if normpath(&dirname(&norm)) != tmp.0 {
        return Err(Refusal::WrongParent);
    }
    if !basename(&norm).starts_with(PROFILE_PREFIX) {
        return Err(Refusal::WrongName);
    }
    Ok(ContainedProfileDir { path: norm })
}

/// `session._SID_RE`: `s` and one or more ASCII digits, the whole string (`\A` and `\Z`, never `^` and `$`).
#[must_use]
pub fn is_minted_sid(sid: &str) -> bool {
    sid.strip_prefix('s').is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
}

/// `session._contained_artifact_dir`, as a token: the id has the shape iris mints, the directory's name is that id, and it
/// sits directly inside the artifacts root.
pub fn contain_artifact_dir(sid: &str, raw: &str, root: &ArtifactsRoot) -> Result<ContainedArtifactDir, Refusal> {
    if !is_minted_sid(sid) {
        return Err(Refusal::BadSessionId);
    }
    if raw.is_empty() {
        return Err(Refusal::NotAPath);
    }
    let norm = normpath(raw);
    if basename(&norm) != sid {
        return Err(Refusal::WrongName);
    }
    if normpath(&dirname(&norm)) != root.0 {
        return Err(Refusal::WrongParent);
    }
    Ok(ContainedArtifactDir { path: norm })
}

/// What a profile-directory delete did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Removal {
    /// Nothing is left at the path.
    Removed,
    /// Left alone: the leaf is a symlink, or not a directory, or something remained.
    Kept,
}

/// Is the contained directory a REAL directory this uid owns: `lstat` says a directory (so not a symlink, not a file, not missing)
/// and its owner is the uid this process runs as. The third claim of a session's identity (a profile directory IRIS made) as a fact
/// about the disk and not about the record's own text. STRICTER than the frozen Python, which reads the text only.
#[must_use]
pub fn is_real_dir_owned_by_us(dir: &ContainedProfileDir) -> bool {
    match crate::identity::own_uid() {
        Some(uid) => is_real_dir_owned_by(dir, uid),
        None => false,
    }
}

/// The predicate behind [`is_real_dir_owned_by_us`], with the uid given, so a test can ask it about a uid that is not
/// this process's (a test cannot make a directory another uid owns without root).
fn is_real_dir_owned_by(dir: &ContainedProfileDir, uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    match fs::symlink_metadata(Path::new(&dir.path)) {
        Ok(m) => m.is_dir() && m.uid() == uid,
        Err(_) => false,
    }
}

/// `session._remove_profile_dir`: delete a session's profile directory, recursively, by the validated string. A leaf that is
/// a symlink or not a directory is left alone, and no link inside the tree is followed. `Removed` says NOTHING IS LEFT,
/// never "it passed containment".
#[must_use]
pub fn remove_profile_dir(dir: &ContainedProfileDir) -> Removal {
    let path = Path::new(&dir.path);
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => {}
        _ => return Removal::Kept,
    }
    // Errors are ignored as `shutil.rmtree(ignore_errors=True)` ignores them: what remains is what `Removed` is about.
    let _ = fs::remove_dir_all(path);
    if fs::symlink_metadata(path).is_err() { Removal::Removed } else { Removal::Kept }
}

/// `session._remove_empty_artifact_dir`: `rmdir` the validated string. The kernel is what enforces "holds nothing" (a
/// non-empty directory cannot be removed) and "is not a link" (a symlink is `ENOTDIR`). Returns whether it removed one.
#[must_use]
pub fn remove_empty_artifact_dir(dir: &ContainedArtifactDir) -> bool {
    fs::remove_dir(&dir.path).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normpath_is_posixpath_normpath() {
        for (raw, want) in [
            ("/tmp/a/../b", "/tmp/b"),
            ("/tmp//a/./b/", "/tmp/a/b"),
            ("//tmp", "//tmp"),
            ("///tmp", "/tmp"),
            ("/..", "/"),
            ("../a", "../a"),
            ("a/../..", ".."),
            ("a/..", "."),
            ("", "."),
            ("/tmp/hop/../iris-session-V", "/tmp/iris-session-V"),
        ] {
            assert_eq!(normpath(raw), want, "{raw:?}");
        }
    }

    #[test]
    fn a_real_dir_counts_as_ours_only_for_the_uid_that_owns_it() {
        // Coordinator, P8-17 review: dropping the uid comparison from the predicate passed every other test, because a test
        // cannot make a directory another uid owns without root. Asked with a uid that is not the owner's, it must say no.
        let root = std::env::temp_dir().join(format!(
            "iris-state-uidtest-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        let root_s = root.to_str().unwrap().to_string();
        let leaf = format!("{root_s}/iris-session-u");
        fs::create_dir(&leaf).unwrap();
        let tmp = TempRoot::new(&root_s).unwrap();
        let dir = contain_profile_dir(&leaf, &tmp).unwrap();
        let own = crate::identity::own_uid().expect("own uid");
        let ours = is_real_dir_owned_by(&dir, own);
        let theirs = is_real_dir_owned_by(&dir, own.wrapping_add(1));
        let via_us = is_real_dir_owned_by_us(&dir);
        fs::remove_dir(&leaf).unwrap();
        fs::remove_dir(&root).unwrap();
        assert!(ours, "a directory this uid made is ours");
        assert!(!theirs, "the same directory asked about another uid is not");
        assert!(via_us, "the public predicate asks about this process's uid");
    }

    #[test]
    fn dirname_and_basename_follow_posixpath() {
        assert_eq!(dirname("/tmp/x"), "/tmp");
        assert_eq!(dirname("/x"), "/");
        assert_eq!(dirname("x"), "");
        assert_eq!(dirname("//"), "//");
        assert_eq!(basename("/tmp/x"), "x");
        assert_eq!(basename("/tmp/"), "");
    }

    #[test]
    fn only_a_direct_child_with_the_prefix_is_contained() {
        let tmp = TempRoot::new("/tmp/t").unwrap();
        assert!(contain_profile_dir("/tmp/t/iris-session-a", &tmp).is_ok());
        assert!(contain_profile_dir("/tmp/t/iris-session-a/", &tmp).is_ok());
        assert!(contain_profile_dir("/tmp/t/./x/../iris-session-a", &tmp).is_ok());
        assert_eq!(contain_profile_dir("/tmp/t/iris-session-a/sub", &tmp), Err(Refusal::WrongParent));
        assert_eq!(contain_profile_dir("/tmp/t/iris-session-a/..", &tmp), Err(Refusal::WrongParent));
        assert_eq!(contain_profile_dir("/home/me", &tmp), Err(Refusal::WrongParent));
        assert_eq!(contain_profile_dir("/tmp/t/Iris-Session-a", &tmp), Err(Refusal::WrongName));
        assert_eq!(contain_profile_dir("/TMP/T/iris-session-a", &tmp), Err(Refusal::WrongParent));
        assert_eq!(contain_profile_dir("/tmp/t/evil-iris-session-a", &tmp), Err(Refusal::WrongName));
        assert_eq!(contain_profile_dir("iris-session-a", &tmp), Err(Refusal::WrongParent));
        assert_eq!(contain_profile_dir("", &tmp), Err(Refusal::NotAPath));
        // a NUL is text to the judgement (as in the Python), and stops at the delete: no system call takes one
        let nul = contain_profile_dir("/tmp/t/iris-session-a\0", &tmp).unwrap();
        assert_eq!(remove_profile_dir(&nul), Removal::Kept);
    }

    #[test]
    fn a_temp_root_is_absolute() {
        assert!(TempRoot::new("tmp").is_none() && TempRoot::new("").is_none() && TempRoot::new("./tmp").is_none());
        assert!(TempRoot::new("/tmp\0").is_none());
        assert_eq!(TempRoot::new("/tmp//x/../y/").unwrap().as_str(), "/tmp/y");
    }

    #[test]
    fn the_token_holds_the_normalised_string() {
        let tmp = TempRoot::new("/tmp/t").unwrap();
        let t = contain_profile_dir("/tmp/t/hop/../iris-session-a/", &tmp).unwrap();
        assert_eq!(t.as_str(), "/tmp/t/iris-session-a");
    }

    #[test]
    fn an_artifact_dir_is_named_by_its_own_session_id_directly_in_the_root() {
        let root = ArtifactsRoot::beside("/tmp/x/sessions.json");
        assert_eq!(root.as_str(), "/tmp/x/artifacts");
        assert!(contain_artifact_dir("s12", "/tmp/x/artifacts/s12", &root).is_ok());
        assert_eq!(contain_artifact_dir("s12", "/tmp/x/artifacts-evil/s12", &root), Err(Refusal::WrongParent));
        assert_eq!(contain_artifact_dir("s12", "/tmp/x/artifacts/s13", &root), Err(Refusal::WrongName));
        assert_eq!(contain_artifact_dir("s12\n", "/tmp/x/artifacts/s12\n", &root), Err(Refusal::BadSessionId));
        assert_eq!(contain_artifact_dir("../s12", "/tmp/x/artifacts/../s12", &root), Err(Refusal::BadSessionId));
        assert_eq!(ArtifactsRoot::beside("sessions.json").as_str(), "artifacts");
    }
}
