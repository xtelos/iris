//! The out-path door (P8-30, owed from P8-27): the ONE place a caller-chosen output path is judged, made and written, ported from the
//! frozen `iris/paths.py` (`_judge`, `_prepared`, `write_out`, `named_out`, the artifact root, `outside_root`, and the sensitive-location
//! judgement). A path a caller names is a courtesy copy of what iris judged, never evidence, so failing to write it costs the file and
//! never the verdict: the writers return an error STRING and never panic, which is what lets a caller emit its verdict first.
//!
//! THE ORDER IS THE CONTRACT: judge, THEN make directories, THEN write. A containment check after the `mkdir` would already have created
//! directories outside the root, so nothing exists before [`Door::judge`] has spoken, and it is checked AGAIN after the `mkdir` and after
//! the open (the check/use race): the descriptor's own path (`/proc/self/fd`) must still be inside the root and not a sensitive place.
//!
//! The threat model is an MCP caller that was prompt-injected (`out: ~/.ssh/authorized_keys`), so by default every output is contained in
//! [`Door::artifact_root`], `outside_root` is the explicit consent to leave it (named in the result), and a fixed list of execution and
//! persistence locations is refused even with that consent (`IRIS_ALLOW_SENSITIVE_OUT=1`, read here and nowhere else, is the human's lift).
//!
//! Linux only. The macOS and Windows deny lists are P8-26a and P8-26b (held on Q-4): this file does not invent them, and `iris-state`
//! does not compile for Windows (`lib.rs`).
//!
//! Ported from `paths.py`: the `atomic` and `no_replace` writer (`Door::write_out_atomic`, P8-43, held to the Python by `tests/outpath_atomic.rs`; `iris learn --write`
//! is its first caller, `--film`, flow save and the derived films are its later ones), and deliberately NOT yet: `out_check` (the baseline's two-file judgement), the downloads directory (P8-38). Every difference from the
//! Python that is not a difference of wording is listed here:
//!
//! * a path with a component that is not UTF-8 is REFUSED where the Python would carry its surrogate escapes through (the front hands every
//!   non-UTF-8 argument to the Python whole, so only a link target or a cwd can be one here);
//! * `os.getcwd()` failing inside a RELATIVE `artifact_root` derivation answers `could not resolve` where the Python raises.
//! * a DIRECTORY component shaped like an NTFS 8.3 alias (`GIT~1`, `NAME~N.EXT`) on the way to a destination outside the artifact root is REFUSED
//!   ([`sensitive_cause`]) where the Python admits it (security-auditor F1: on `/mnt/c` it names `.git`); the stricter side, never the looser.
//! * the OTHER stricter-than-Python difference is the one `dirs::var` already makes: a variable that is not UTF-8 is refused by name where the Python's
//!   `os.environ` carries the surrogate-escaped value ([`Door::artifact_root_info`] and the state path).

use std::collections::HashMap;
use std::fs;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::sync::{Arc, Mutex};

use iris_verdict::{pystr, Value};

use crate::contain::{basename, dirname, normpath};
use crate::dirs::{self, Env};

/// `IRIS_ARTIFACT_ROOT`: where every caller-chosen output is contained unless the caller escapes it. A RELATIVE value is ignored.
pub const ARTIFACT_ROOT_ENV: &str = "IRIS_ARTIFACT_ROOT";
/// The human-only lift of the sensitive-location list: in the environment of the process that launched iris, and nowhere else.
pub const SENSITIVE_ESCAPE_ENV: &str = "IRIS_ALLOW_SENSITIVE_OUT";
/// The words every sensitive refusal opens with.
pub const SENSITIVE_RULE: &str = "persistence/execution location: not writable even with outside_root";

const SENSITIVE_COMPONENTS: [&str; 4] = [".git", ".husky", ".ssh", ".gnupg"];
const SENSITIVE_TOP: [&str; 11] = ["etc", "usr", "bin", "sbin", "boot", "root", "opt", "proc", "sys", "dev", "run"];
const SENSITIVE_VAR: [&str; 2] = ["spool", "lib"];
const SENSITIVE_NAMES: [&str; 19] = [
    "authorized_keys",
    "authorized_keys2",
    ".envrc",
    ".npmrc",
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".bash_logout",
    ".profile",
    ".zshrc",
    ".zshenv",
    ".zprofile",
    ".zlogin",
    ".zlogout",
    ".xprofile",
    ".xinitrc",
    ".xsession",
    ".xsessionrc",
    ".pam_environment",
];

/// The bytes every WebVTT file iris writes begins with (`paths.VTT_HEAD`).
pub const VTT_HEAD: &[u8] = b"WEBVTT\n\nNOTE\niris: written from the sidecar timeline";
/// A JSON artifact bigger than this is not read to classify it.
const JSON_PEEK: u64 = 1 << 20;

// ------------------------------------------------------------------------------------------------------------------ path text

fn is_abs(path: &str) -> bool {
    path.starts_with('/')
}

/// `posixpath.join(a, b)`.
fn join(a: &str, b: &str) -> String {
    if is_abs(b) {
        b.to_string()
    } else if a.is_empty() || a.ends_with('/') {
        format!("{a}{b}")
    } else {
        format!("{a}/{b}")
    }
}

/// `str(OSError)`: `[Errno N] strerror` and, when the call had a file name, `: 'name'` in the Python's own quoting.
pub fn os_error_text(e: &io::Error, filename: Option<&str>) -> String {
    let Some(n) = e.raw_os_error() else { return e.to_string() };
    let text = io::Error::from_raw_os_error(n).to_string();
    let strerror = text.strip_suffix(&format!(" (os error {n})")).unwrap_or(&text);
    match filename {
        Some(f) => format!("[Errno {n}] {strerror}: {}", pystr::str_repr(f)),
        None => format!("[Errno {n}] {strerror}"),
    }
}

/// `str(OSError)` for a call with two file names (`os.replace(src, dst)`): `[Errno N] strerror: 'src' -> 'dst'`.
pub fn os_error_text_pair(e: &io::Error, from: &str, to: &str) -> String {
    let one = os_error_text(e, Some(from));
    if e.raw_os_error().is_none() { one } else { format!("{one} -> {}", pystr::str_repr(to)) }
}

fn cwd() -> Result<String, String> {
    match std::env::current_dir() {
        Ok(p) => p.to_str().map(str::to_string).ok_or_else(|| "a working directory that is not UTF-8".to_string()),
        Err(e) => Err(os_error_text(&e, None)),
    }
}

/// `os.path.abspath`.
fn abspath(path: &str) -> Result<String, String> {
    if is_abs(path) { Ok(normpath(path)) } else { Ok(normpath(&join(&cwd()?, path))) }
}

/// `os.path.realpath(path)`, non-strict, as CPython 3.10's `posixpath._joinrealpath` does it: every existing component is followed (a
/// dangling link too), the unmade tail is kept, a loop leaves the rest unresolved. `Err` only for a link target that is not UTF-8.
pub fn realpath(path: &str) -> Result<String, String> {
    let mut seen: HashMap<String, Option<String>> = HashMap::new();
    let (resolved, _) = joinrealpath("", path, &mut seen)?;
    abspath(&resolved)
}

fn joinrealpath(path: &str, rest: &str, seen: &mut HashMap<String, Option<String>>) -> Result<(String, bool), String> {
    let (mut path, mut rest) = (path.to_string(), rest.to_string());
    if is_abs(&rest) {
        rest = rest[1..].to_string();
        path = "/".to_string();
    }
    while !rest.is_empty() {
        let (name, tail) = match rest.split_once('/') {
            Some((n, t)) => (n.to_string(), t.to_string()),
            None => (rest.clone(), String::new()),
        };
        rest = tail;
        if name.is_empty() || name == "." {
            continue;
        }
        if name == ".." {
            if path.is_empty() {
                path = "..".to_string();
            } else {
                let (head, tail) = (dirname(&path), basename(&path).to_string());
                path = if tail == ".." { join(&join(&head, ".."), "..") } else { head };
            }
            continue;
        }
        let newpath = join(&path, &name);
        let is_link = fs::symlink_metadata(&newpath).is_ok_and(|m| m.file_type().is_symlink());
        if !is_link {
            path = newpath;
            continue;
        }
        if let Some(entry) = seen.get(&newpath) {
            if let Some(cached) = entry {
                path = cached.clone();
                continue;
            }
            // not resolved: a symlink loop. Return the resolved part and the rest unchanged.
            return Ok((join(&newpath, &rest), false));
        }
        seen.insert(newpath.clone(), None);
        let target = fs::read_link(&newpath).map_err(|e| os_error_text(&e, Some(&newpath)))?;
        let target = target.to_str().ok_or_else(|| format!("the link {newpath} points at a path that is not UTF-8"))?.to_string();
        let (resolved, ok) = joinrealpath(&path, &target, seen)?;
        path = resolved;
        if !ok {
            return Ok((join(&path, &rest), false));
        }
        seen.insert(newpath, Some(path.clone()));
    }
    Ok((path, true))
}

/// `os.path.commonpath([root, candidate]) == root`, `False` for a ValueError (an absolute and a relative path mixed).
pub fn inside(candidate: &str, root_real: &str) -> bool {
    if is_abs(candidate) != is_abs(root_real) {
        return false;
    }
    let comps = |p: &str| p.split('/').filter(|c| !c.is_empty() && *c != ".").map(str::to_string).collect::<Vec<_>>();
    let (a, b) = (comps(root_real), comps(candidate));
    let common = a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count();
    let prefix = if is_abs(root_real) { "/" } else { "" };
    format!("{prefix}{}", a[..common].join("/")) == root_real
}

/// `[part.casefold() for part in path.split("/") if part]`.
fn parts(path: &str) -> Vec<String> {
    path.split('/').filter(|p| !p.is_empty()).map(pystr::casefold).collect()
}

fn lib_like(first: &str) -> bool {
    matches!(first, "lib" | "lib32" | "lib64" | "libx32")
}

/// `os.path.expanduser("~" + rest)`: `HOME` when SET (even empty), else the password database's home, else the `~` left as it was.
fn expanduser(env: &dyn Env, rest: &str) -> String {
    let home = env.get("HOME").or_else(dirs::passwd_home);
    match home {
        Some(h) => {
            let h = h.trim_end_matches('/');
            let out = format!("{h}{rest}");
            if out.is_empty() { "/".to_string() } else { out }
        }
        None => format!("~{rest}"),
    }
}

/// Why `path` (a lexical or realpath string) is an execution or persistence location, or `None` (`paths._sensitive_cause`). The homes are the
/// caller's: [`Door::homes`].
pub fn sensitive_cause(path: &str, directory: bool, homes: &[String]) -> Option<&'static str> {
    let parts = parts(path);
    if parts.is_empty() {
        return None;
    }
    for home in homes {
        let base = self::parts(home);
        if parts.len() > base.len() && parts[..base.len()] == base[..] && parts[base.len()].starts_with('.') {
            return Some("a dotfile or dot directory in the home directory");
        }
    }
    if parts[0] == "home" && parts.len() >= 3 && parts[2].starts_with('.') {
        return Some("a dotfile or dot directory in a user's home directory");
    }
    for part in &parts {
        if let Some(c) = SENSITIVE_COMPONENTS.iter().find(|c| *c == part) {
            return Some(match *c {
                ".git" => "a .git path",
                ".husky" => "a .husky path",
                ".ssh" => "a .ssh path",
                _ => "a .gnupg path",
            });
        }
    }
    if parts.windows(2).any(|w| w[0] == ".github" && w[1] == "workflows") {
        return Some("a CI workflow directory");
    }
    if SENSITIVE_TOP.contains(&parts[0].as_str()) || lib_like(&parts[0]) {
        return Some("a system directory");
    }
    if parts[0] == "var" && parts.len() > 1 && SENSITIVE_VAR.contains(&parts[1].as_str()) {
        return Some("a system directory");
    }
    if !directory && parts.last().is_some_and(|l| SENSITIVE_NAMES.contains(&l.as_str())) {
        return Some("a file that is run or read by name");
    }
    // AN NTFS 8.3 SHORT NAME IS ANOTHER SPELLING OF A LONG ONE (P8-30 review, security-auditor F1; NOT in the frozen Python, which admits it). On a Windows
    // volume mounted into WSL (`/mnt/c`, drvfs) the kernel resolves `GIT~1` to the `.git` of the same directory, and neither `realpath` (an alias is not a link)
    // nor the descriptor's own path (`/proc/self/fd` keeps the name it was opened by) turns it back into the long one, so every list above is blind to it:
    // `GIT~1/hooks/pre-commit` was admitted where `.git/hooks/pre-commit` is refused. Refused HERE on the shape alone, on any platform, because the door
    // cannot ask the volume: a directory component that reads `NAME~N` or `NAME~N.EXT` is a path iris will not judge to be harmless. The final component of
    // a FILE is not "on the way" (a new long name cannot be an alias), and a directory that is the root iris owns never reaches this judgement.
    let on_the_way = if directory { &parts[..] } else { &parts[..parts.len() - 1] };
    if on_the_way.iter().any(|p| short_name_shaped(p)) {
        return Some("an NTFS 8.3 short name (NAME~N), which can spell a .git, .ssh or other sensitive directory the list does not recognise");
    }
    None
}

/// Is `component` shaped like an NTFS 8.3 alias, `NAME~N` or `NAME~N.EXT` (a tilde after at least one character, then digits, then the end or a dot)?
/// Broad on purpose: `X~1` is a plain name on every other filesystem, and refusing a directory so named costs a rename, never a hole. Public because the upload door, which READS a file that
/// already exists, applies it to the final component too, which [`sensitive_cause`] (a judgement for a name a write is about to create) deliberately does not.
#[must_use]
pub fn short_name_shaped(component: &str) -> bool {
    component.match_indices('~').any(|(at, _)| {
        let tail = &component[at + 1..];
        let digits = tail.bytes().take_while(u8::is_ascii_digit).count();
        at > 0 && digits > 0 && (digits == tail.len() || tail.as_bytes()[digits] == b'.')
    })
}

// ------------------------------------------------------------------------------------------------------------------ the artifacts

/// What the first bytes of a file say iris wrote it (`paths.artifact_kind`).
#[must_use]
pub fn artifact_kind(head: &[u8]) -> Option<&'static str> {
    if head.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some("png");
    }
    if head.len() >= 8 && &head[4..8] == b"ftyp" {
        return Some("mp4");
    }
    if head.starts_with(b"\x1a\x45\xdf\xa3") {
        return Some("webm");
    }
    if head.starts_with(b"GIF8") {
        return Some("gif");
    }
    if head.starts_with(VTT_HEAD) {
        return Some("vtt");
    }
    let stripped = lstrip(head);
    if stripped.starts_with(b"{") {
        let window = &stripped[..stripped.len().min(48)];
        if window.windows(8).any(|w| w == b"\"format\"") {
            return Some("json-flow");
        }
        return json_kind(stripped);
    }
    None
}

/// `bytes.lstrip()`: ASCII whitespace.
fn lstrip(b: &[u8]) -> &[u8] {
    let n = b.iter().take_while(|c| matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)).count();
    &b[n..]
}

/// `paths._json_kind`: the kind of an iris JSON artifact by its top-level keys.
fn json_kind(raw: &[u8]) -> Option<&'static str> {
    // a baseline sidecar the frozen Python wrote can hold a lone surrogate escape (`name`): read as `json.loads` reads it, or iris would refuse to replace its own artifact
    let Ok(Value::Dict(items)) = crate::json::loads_standin(raw) else { return None };
    let has = |k: &str| items.iter().any(|(key, _)| key == k);
    let mut keys: Vec<&str> = items.iter().map(|(k, _)| k.as_str()).collect();
    keys.sort_unstable();
    keys.dedup();
    if has("format") {
        return Some("json-flow");
    }
    if keys == ["bytes", "environment", "name"] {
        return Some("json-baseline");
    }
    if ["iris_version", "screenplay", "recorded_at_unix", "film"].iter().all(|k| has(k)) {
        return Some("json-film");
    }
    if ["iris_version", "post", "derived_from"].iter().all(|k| has(k)) {
        return Some("json-post");
    }
    None
}

/// `paths._guards_a_foreign_file`: data whose NAME iris chose rather than the caller (the caption file).
fn guards_a_foreign_file(sample: &[u8]) -> bool {
    sample[..sample.len().min(VTT_HEAD.len())].starts_with(VTT_HEAD)
}

/// `paths.overwrite_refusal`: why an existing file at `target` must not be replaced by data starting `sample`.
pub fn overwrite_refusal(target: &str, sample: &[u8]) -> Option<String> {
    let Ok(st) = fs::symlink_metadata(target) else { return None };
    if !st.file_type().is_file() || st.len() == 0 {
        return None;
    }
    let read = || -> io::Result<Vec<u8>> {
        let mut file = fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW).open(target)?;
        let mut head = vec![0u8; 64];
        let n = io::Read::read(&mut file, &mut head)?;
        head.truncate(n);
        if lstrip(&head).starts_with(b"{") && artifact_kind(&head).is_none() && st.len() <= JSON_PEEK {
            // A JSON artifact is named by its keys, which sit past the first 64 bytes.
            while (head.len() as u64) < st.len() {
                let mut more = vec![0u8; usize::try_from(st.len()).unwrap_or(usize::MAX) - head.len()];
                let n = io::Read::read(&mut file, &mut more)?;
                if n == 0 {
                    break;
                }
                head.extend_from_slice(&more[..n]);
            }
        }
        Ok(head)
    };
    let head = match read() {
        Ok(h) => h,
        Err(e) => {
            return Some(format!(
                "{target} exists and cannot be read ({}), so iris cannot tell it from an artifact it wrote and will not replace it",
                os_error_text(&e, None)
            ));
        }
    };
    let mine = artifact_kind(&sample[..sample.len().min(JSON_PEEK as usize)]);
    if mine.is_some() && artifact_kind(&head) == mine {
        return None;
    }
    if mine == Some("vtt") {
        return Some(format!(
            "a subtitle file iris did not write is at {target}; it was left alone (iris names a caption file after the film, so it never replaces one it did not write: move or rename it, or give the film another name)"
        ));
    }
    let kind = mine.map_or_else(|| "data of no known kind".to_string(), |m| format!("a {m}"));
    Some(format!(
        "{target} already exists and is not an artifact iris wrote (iris was about to write {kind}), and --outside-root is consent to the place, not to replacing a file: remove it or choose another name"
    ))
}

fn hard_link_refusal(target: &str, nlink: u64) -> String {
    format!(
        "{target} has {nlink} hard links, so iris will not write through it: a link planted beside an artifact would carry the write to a file somewhere else. Remove the extra link or choose another name"
    )
}

// ------------------------------------------------------------------------------------------------------------------ the door

/// What was said about the artifact root on the way to a write, said once in the next result that names a written path. Keyed by root so a
/// note about one root is never printed beside a write into another, and drained when it is said.
static NOTES: Mutex<Option<HashMap<String, String>>> = Mutex::new(None);

fn post_note(root: &str, text: String) {
    NOTES.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get_or_insert_with(HashMap::new).insert(root.to_string(), text);
}

fn take_note(root: &str) -> Option<String> {
    NOTES.lock().unwrap_or_else(std::sync::PoisonError::into_inner).as_mut().and_then(|m| m.remove(root))
}

/// The single judgement (`paths._judge`'s tuple). Nothing was touched to make it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Judged {
    /// Why the path is refused, or `None`.
    pub error: Option<String>,
    /// The ONE string the output is made and opened by (set when not refused).
    pub target: Option<String>,
    /// The write leaves the artifact root (`outside_root` consented and used).
    pub escaped: bool,
    /// The real path of the root the destination is inside, when it is inside one.
    pub matched: Option<String>,
}

impl Judged {
    fn refused(why: String) -> Judged {
        Judged { error: Some(why), target: None, escaped: false, matched: None }
    }
}

/// What a result says about an output that was written (`paths.named_out`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Named {
    /// The resolved path (the path as given when it was refused).
    pub out: String,
    /// `outside_root: true` ONLY when the write really left the artifact root, so an escape is never silent and a flag that escaped nothing
    /// claims nothing.
    pub outside_root: bool,
    /// What iris did to the artifact root on the way (repaired its mode), said once.
    pub note: Option<String>,
}

/// The door, over one environment.
pub struct Door<'e> {
    env: &'e dyn Env,
}

impl<'e> Door<'e> {
    #[must_use]
    pub fn new(env: &'e dyn Env) -> Door<'e> {
        Door { env }
    }

    /// `os.geteuid()`.
    #[must_use]
    pub fn euid(&self) -> u32 {
        // the owner of /proc/self is the process's uid (no libc call, as `dirs::passwd_home` reads it)
        fs::metadata("/proc/self").map_or(u32::MAX, |m| m.uid())
    }

    /// `session.state_path()`: `IRIS_SESSIONS`, else `$XDG_STATE_HOME` or `~/.local/state`, then `iris/sessions.json`.
    fn state_path(&self) -> String {
        if let Some(o) = self.env.get("IRIS_SESSIONS").filter(|o| !o.is_empty()) {
            return o;
        }
        let base = self.env.get("XDG_STATE_HOME").filter(|b| !b.is_empty()).unwrap_or_else(|| expanduser(self.env, "/.local/state"));
        join(&join(&base, "iris"), "sessions.json")
    }

    /// `session.artifacts_root()`: where per-session artifact directories live, beside the state file.
    #[must_use]
    pub fn artifacts_root(&self) -> String {
        join(&dirname(&self.state_path()), "artifacts")
    }

    /// `cli.baselines_root()`: where baselines live, beside the session state and not in the user's repo (a baseline is iris's evidence, not the project's source).
    #[must_use]
    pub fn baselines_root(&self) -> String {
        join(&dirname(&self.state_path()), "baselines")
    }

    /// `paths._default_root()`: (root, ignored), the root derived from the state file, with a RELATIVE state directory refused.
    fn default_root(&self) -> Result<(String, bool), String> {
        let derived = dirname(&self.state_path());
        if is_abs(&derived) {
            return Ok((abspath(&join(&derived, "artifacts"))?, false));
        }
        let base = match self.env.get("IRIS_SESSIONS").filter(|o| is_abs(o)) {
            Some(o) => dirname(&o),
            None => {
                let xdg = self.env.get("XDG_STATE_HOME").filter(|x| is_abs(x)).unwrap_or_else(|| expanduser(self.env, "/.local/state"));
                join(&xdg, "iris")
            }
        };
        Ok((abspath(&join(&base, "artifacts"))?, true))
    }

    /// `(root, source)`: `source` is `env`, `default`, `default:env-relative-ignored` or `default:state-relative-ignored`.
    ///
    /// # Errors
    /// The working directory a relative derivation needs does not exist.
    pub fn artifact_root_info(&self) -> Result<(String, &'static str), String> {
        // A VARIABLE THAT IS SET TO BYTES THAT ARE NOT UTF-8 IS REFUSED BY NAME, never read as unset (security-auditor I2, P8-30 review): the Python carries
        // its surrogate escapes through, and "unset" here would put the capture under the DEFAULT root (possibly the box's real state directory) instead of
        // the one the human set, which is what `dirs::var` refuses for every other location since P8-17. `HOME` is read by every judgement (the homes rule).
        let unreadable = |name: &str| format!("{name} is set to bytes that are not UTF-8, so iris cannot say where its artifacts live (fix or unset it)");
        for name in [ARTIFACT_ROOT_ENV, "HOME"] {
            if self.env.not_unicode(name) {
                return Err(unreadable(name));
            }
        }
        let configured = self.env.get(ARTIFACT_ROOT_ENV).unwrap_or_default();
        if !configured.is_empty() && is_abs(&configured) {
            return Ok((normpath(&configured), "env"));
        }
        for name in ["IRIS_SESSIONS", "XDG_STATE_HOME"] {
            if self.env.not_unicode(name) {
                return Err(unreadable(name));
            }
        }
        let (root, state_ignored) = self.default_root()?;
        if !configured.is_empty() {
            return Ok((root, "default:env-relative-ignored"));
        }
        Ok((root, if state_ignored { "default:state-relative-ignored" } else { "default" }))
    }

    /// The directory every caller-chosen output is contained in unless the caller escapes it.
    ///
    /// # Errors
    /// As [`Door::artifact_root_info`].
    pub fn artifact_root(&self) -> Result<String, String> {
        self.artifact_root_info().map(|(r, _)| r)
    }

    /// `paths.out_target`: the ONE string an output is judged, made and opened by. `abspath` collapses `a/b/../c` lexically and the kernel does
    /// not, so the directory is made from this string, the file is opened by this string and the containment test judges this string.
    pub fn out_target(&self, path: &str, outside_root: bool) -> Result<String, String> {
        if is_abs(path) || outside_root {
            return abspath(path);
        }
        abspath(&join(&self.artifact_root()?, path))
    }

    fn basic_refusal(path: &str, directory: bool) -> Option<String> {
        if path.is_empty() {
            return Some("an output path must be a non-empty string".to_string());
        }
        if path.contains('\0') {
            return Some("an output path cannot contain a NUL byte".to_string());
        }
        if !directory {
            // A trailing separator or a "." / ".." leaf names a DIRECTORY.
            if path.ends_with('/') {
                return Some("an output path must name a file, not a directory".to_string());
            }
            let leaf = basename(path);
            if leaf == "." || leaf == ".." {
                return Some(format!("an output path must name a file, not {}", pystr::str_repr(leaf)));
            }
        }
        None
    }

    /// Every spelling of the user's home the rule judges against: the passwd home and `expanduser("~")`, each as given and realpath-resolved.
    /// Never `/`, never relative.
    pub fn homes(&self) -> Vec<String> {
        let mut found: Vec<String> = Vec::new();
        for home in [dirs::passwd_home(), Some(expanduser(self.env, ""))].into_iter().flatten() {
            if !is_abs(&home) {
                continue;
            }
            for form in [Some(normpath(&home)), realpath(&home).ok()].into_iter().flatten() {
                if form != "/" && !found.contains(&form) {
                    found.push(form);
                }
            }
        }
        found
    }

    /// `paths.sensitive_cause(path, directory)` (P8-38): the shared list the write door and the upload deny list both read. Judges a string and touches nothing; the
    /// `IRIS_ALLOW_SENSITIVE_OUT` escape is NOT consulted here (it lifts the WRITE rule only, and must not unlock reading a key into a page).
    #[must_use]
    pub fn sensitive(&self, path: &str, directory: bool) -> Option<&'static str> {
        sensitive_cause(path, directory, &self.homes())
    }

    /// `os.path.expanduser("~" + rest)` over this door's environment.
    #[must_use]
    pub fn expand_home(&self, rest: &str) -> String {
        expanduser(self.env, rest)
    }

    /// `paths._real_form`: the destination as the kernel will resolve it: every existing component followed, the unmade tail kept, the final
    /// component never followed.
    fn real_form(target: &str, directory: bool) -> Result<String, String> {
        if directory {
            return realpath(target);
        }
        let parent = dirname(target);
        let parent = if parent.is_empty() { "/".to_string() } else { parent };
        Ok(join(&realpath(&parent)?, basename(target)))
    }

    /// True when `real` is inside a root iris owns that is not broad enough to hide a home: `/` and any root that contains `$HOME` exempt nothing.
    fn owned_root_containing(&self, real: &str, roots: &[String]) -> bool {
        let homes: Vec<String> = self.homes().iter().filter_map(|h| realpath(h).ok()).collect();
        for root in roots {
            let Ok(root_real) = realpath(root) else { continue };
            if root_real == "/" || homes.iter().any(|h| inside(h, &root_real)) {
                continue;
            }
            if inside(real, &root_real) {
                return true;
            }
        }
        false
    }

    /// The refusal text for a sensitive destination, or `None`. Judges only; touches nothing.
    fn sensitive_refusal(&self, target: &str, directory: bool, roots: &[String]) -> Option<String> {
        if self.env.get(SENSITIVE_ESCAPE_ENV).as_deref() == Some("1") {
            return None;
        }
        let real = match Self::real_form(target, directory) {
            Ok(r) => r,
            Err(why) => return Some(format!("could not resolve {target} ({why}), so iris cannot say where it would be written")),
        };
        if !directory && target == real && real == "/dev/null" {
            return None; // a sink: nothing written there persists, and `--out /dev/null` is a real use
        }
        if self.owned_root_containing(&real, roots) {
            return None;
        }
        let homes = self.homes();
        for form in [target, real.as_str()] {
            if let Some(cause) = sensitive_cause(form, directory, &homes) {
                return Some(format!(
                    "{SENSITIVE_RULE} ({form} is {cause}). Nothing was written. Choose a destination that is not a startup, hook, key or system location, for example a PNG under a repo's docs or /tmp"
                ));
            }
        }
        None
    }

    /// `paths._judge`: the single judgement. Touches nothing. `extra_roots` are directories iris itself owns where a writer legitimately lives:
    /// they admit a path exactly as the artifact root does, and nothing else is admitted.
    #[must_use]
    pub fn judge(&self, path: &str, directory: bool, outside_root: bool, extra_roots: &[String]) -> Judged {
        if let Some(why) = Self::basic_refusal(path, directory) {
            return Judged::refused(why);
        }
        let root = match self.artifact_root() {
            Ok(r) => r,
            Err(why) => return Judged::refused(format!("could not resolve {path} ({why})")),
        };
        let mut roots = vec![root.clone()];
        roots.extend(extra_roots.iter().cloned());
        let target = match self.out_target(path, outside_root) {
            Ok(t) => t,
            Err(why) => return Judged::refused(format!("could not resolve {path} ({why})")),
        };
        if let Some(why) = self.sensitive_refusal(&target, directory, &roots) {
            return Judged::refused(why);
        }
        let where_ = if directory {
            target.clone()
        } else {
            let d = dirname(&target);
            if d.is_empty() { "/".to_string() } else { d }
        };
        let matched = Self::containing_root(&where_, &roots);
        if !directory && fs::symlink_metadata(&target).is_ok_and(|m| m.file_type().is_symlink()) {
            // Also what O_NOFOLLOW refuses at the open; said here so the refusal names the cause.
            return Judged::refused(format!("{target} is a symbolic link, and iris never writes through one"));
        }
        if matched.is_none() && !outside_root {
            return Judged::refused(format!(
                "{} is outside iris's artifact root {root}, so nothing was written. Either pass --outside-root (outside_root: true over MCP) to write outside it on purpose, or use a path inside the root (a relative name such as 'shot.png' lands there, and the result's `out` names where). A file you find at that path is an EARLIER capture, not this one: do not read it as this run's picture",
                pystr::str_repr(&target)
            ));
        }
        let escaped = matched.is_none();
        Judged { error: None, target: Some(target), escaped, matched }
    }

    /// The real path of the first root `where_` is inside, or `None`. Symlinks of every EXISTING component are resolved on both sides (a
    /// dangling link is followed too), so a link that points out is out, and a prefix test is never used (`root-evil` is not inside `root`).
    fn containing_root(where_: &str, roots: &[String]) -> Option<String> {
        let where_real = realpath(where_).ok()?;
        for root in roots {
            let Ok(root_real) = realpath(root) else { continue };
            if inside(&where_real, &root_real) {
                return Some(root_real);
            }
        }
        None
    }

    /// `paths.out_refusal`: why this output path is refused, or `None`. Judges only.
    #[must_use]
    pub fn out_refusal(&self, path: &str, directory: bool, outside_root: bool, extra_roots: &[String]) -> Option<String> {
        self.judge(path, directory, outside_root, extra_roots).error
    }

    /// `paths.out_check(path, sample, outside_root, extra_roots)`: why `write_out(path, <data starting sample>)` would be refused, or `None`. Touches
    /// nothing. For a writer with TWO files that must stand or fall together (a baseline's image and sidecar): judge both with this BEFORE writing either,
    /// so a refusal at the second can never leave the first replaced beside a stale partner. The refusals `write_out` makes, minus the ones only a real
    /// open can see (a link swapped in after this call): the judgement, the overwrite refusal (a write that escaped the root, or a caption file), the
    /// artifact root's ownership, and a hard-linked regular file.
    #[must_use]
    pub fn out_check(&self, path: &str, sample: &[u8], outside_root: bool, extra_roots: &[String]) -> Option<String> {
        let judged = self.judge(path, false, outside_root, extra_roots);
        if let Some(why) = judged.error {
            return Some(why);
        }
        let target = judged.target.unwrap_or_default();
        if judged.escaped || guards_a_foreign_file(sample) {
            if let Some(why) = overwrite_refusal(&target, sample) {
                return Some(why);
            }
        }
        if self.is_the_artifact_root(judged.matched.as_deref()) {
            let root_real = judged.matched.as_deref().unwrap_or_default();
            if let Ok(st) = fs::metadata(root_real) {
                if st.is_dir() {
                    if let Some(why) = self.root_ownership_refusal(root_real, &st) {
                        return Some(why);
                    }
                }
            }
        }
        match fs::symlink_metadata(&target) {
            Ok(st) if st.file_type().is_file() && st.nlink() > 1 => Some(hard_link_refusal(&target, st.nlink())),
            _ => None,
        }
    }

    /// `paths.named_out`: what a result says about an output that was written.
    #[must_use]
    pub fn named_out(&self, path: &str, outside_root: bool, directory: bool, extra_roots: &[String]) -> Named {
        let judged = self.judge(path, directory, outside_root, extra_roots);
        let ok = judged.error.is_none();
        let out = if ok { judged.target.clone().unwrap_or_else(|| path.to_string()) } else { path.to_string() };
        let note = if ok { self.artifact_root().ok().and_then(|r| take_note(&r)) } else { None };
        Named { out, outside_root: judged.escaped && ok, note }
    }

    /// The artifact root itself (never an extra root, never `/`, the root the test suite sets so that containment is off).
    fn is_the_artifact_root(&self, root_real: Option<&str>) -> bool {
        let Some(root_real) = root_real else { return false };
        root_real != "/" && self.artifact_root().ok().and_then(|r| realpath(&r).ok()).as_deref() == Some(root_real)
    }

    fn root_ownership_refusal(&self, root_real: &str, st: &fs::Metadata) -> Option<String> {
        (st.uid() != self.euid()).then(|| {
            format!(
                "the artifact root {root_real} is owned by uid {}, not by this user (uid {}), so iris will not write in it: another user could swap what is inside. Point IRIS_ARTIFACT_ROOT at a directory you own",
                st.uid(),
                self.euid()
            )
        })
    }

    /// Make the artifact root exist, owned by this user, mode 0700. A root that exists with group or other bits is chmodded to 0700 and the repair
    /// is posted as a note; a root owned by someone else is refused (iris will not chmod a directory it does not own).
    pub fn ensure_private_root(&self, root_real: &str) -> Option<String> {
        let prepare = || -> Result<Option<String>, String> {
            let st = match fs::metadata(root_real) {
                Ok(st) => st,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    makedirs(root_real, 0o700, true).map_err(|(e, name)| os_error_text(&e, Some(&name)))?;
                    fs::metadata(root_real).map_err(|e| os_error_text(&e, Some(root_real)))?
                }
                Err(e) => return Err(os_error_text(&e, Some(root_real))),
            };
            if !st.is_dir() {
                return Ok(Some(format!("the artifact root {root_real} is not a directory")));
            }
            if let Some(why) = self.root_ownership_refusal(root_real, &st) {
                return Ok(Some(why));
            }
            if st.mode() & 0o077 != 0 {
                fs::set_permissions(root_real, fs::Permissions::from_mode(0o700)).map_err(|e| os_error_text(&e, Some(root_real)))?;
                post_note(root_real, format!("made the artifact root {root_real} private (it was mode {:04o}, now 0700): nothing but its owner may write in it", st.mode() & 0o7777));
            }
            Ok(None)
        };
        match prepare() {
            Ok(refusal) => refusal,
            Err(exc) => Some(format!("could not prepare the artifact root {root_real} ({exc})")),
        }
    }

    /// `paths._prepared`: judge, then make. The judgement is the whole of the permission: no directory exists before it has spoken.
    fn prepared(&self, path: &str, directory: bool, outside_root: bool, extra_roots: &[String]) -> Judged {
        let judged = self.judge(path, directory, outside_root, extra_roots);
        if judged.error.is_some() {
            return judged;
        }
        let target = judged.target.clone().unwrap_or_default();
        let made = if directory {
            target.clone()
        } else {
            let d = dirname(&target);
            if d.is_empty() { "/".to_string() } else { d }
        };
        if self.is_the_artifact_root(judged.matched.as_deref()) {
            // THE ROOT IS MADE 0700 ON THE FIRST WRITE INSIDE IT, never by a refusal, and a root that already exists is held to the same mode.
            if let Some(why) = self.ensure_private_root(judged.matched.as_deref().unwrap_or_default()) {
                return Judged::refused(why);
            }
        }
        if let Err((e, name)) = makedirs(&made, 0o777, true) {
            return Judged::refused(format!("could not create {made} ({})", os_error_text(&e, Some(&name))));
        }
        if let Some(root_real) = judged.matched.as_deref() {
            // The check/use race: what exists NOW is not inside the root (a directory was swapped for a link between the judgement and the mkdir).
            if !realpath(&made).is_ok_and(|m| inside(&m, root_real)) {
                return Judged::refused(format!("{made} resolved outside the artifact root while it was being made, so iris refused it"));
            }
        }
        judged
    }

    /// `paths.prepared_out(path, directory, outside_root, extra_roots)`: `(an error string or None, the resolved target, escaped)`. For a writer that opens the file
    /// itself, judged and made by the same door as [`Door::prepare_out`]; the target is the ONE string it is made and opened by.
    #[must_use]
    pub fn prepared_out(&self, path: &str, directory: bool, outside_root: bool, extra_roots: &[String]) -> (Option<String>, Option<String>, bool) {
        let prepared = self.prepared(path, directory, outside_root, extra_roots);
        match prepared.error {
            Some(why) => (Some(why), None, false),
            None => (None, prepared.target, prepared.escaped),
        }
    }

    /// `paths.prepare_out`: make the directory a caller-chosen output needs. An error string, or `None`. Makes nothing for a refused path.
    #[must_use]
    pub fn prepare_out(&self, path: &str, directory: bool, outside_root: bool, extra_roots: &[String]) -> Option<String> {
        self.prepared(path, directory, outside_root, extra_roots).error
    }

    /// Remove the file this call created, and only that one: a refusal after the open must not leave an empty file outside the root, and must
    /// never unlink one that was already there.
    fn discard(target: &str, file: &fs::File, created: bool) {
        if !created {
            return;
        }
        if let (Ok(a), Ok(b)) = (fs::symlink_metadata(target), file.metadata()) {
            if a.dev() == b.dev() && a.ino() == b.ino() {
                let _ = fs::remove_file(target);
            }
        }
    }

    /// `paths.write_out(path, data, outside_root, extra_roots)`: write `data` to a caller-chosen path. An error string, or `None`. Never panics:
    /// the verdict that goes with this file is already decided.
    ///
    /// A FINAL-COMPONENT SYMLINK IS NEVER FOLLOWED (`O_NOFOLLOW`). Overwrite semantics are otherwise `open(path, "wb")`'s, so a path that was
    /// writable before still is, with three exceptions: a write that left the artifact root does not replace an existing non-empty file that is
    /// not the same kind of artifact, a write of iris's caption file does not either wherever it lands, and a file with more than one hard link
    /// is never written through. The open is VERIFIED: the opened descriptor's own path (`/proc/self/fd`) must still be inside the root and not a
    /// sensitive place, and the file is truncated only after that check, so a directory swapped for a link after the `mkdir` cannot have its
    /// target truncated. A new file is created `O_EXCL` and mode 0600, which is what lets a refusal after the open unlink exactly what this call
    /// made. A FIFO or socket at the destination never blocks the call (`O_NONBLOCK`: a FIFO with no reader is `ENXIO`, one with a reader is
    /// refused after the `fstat`).
    #[must_use]
    pub fn write_out(&self, path: &str, data: &[u8], outside_root: bool, extra_roots: &[String]) -> Option<String> {
        let prepared = self.prepared(path, false, outside_root, extra_roots);
        if let Some(e) = prepared.error {
            return Some(e);
        }
        let target = prepared.target.unwrap_or_default();
        if prepared.escaped || guards_a_foreign_file(data) {
            if let Some(e) = overwrite_refusal(&target, data) {
                return Some(e);
            }
        }
        let could_not = |e: &io::Error, name: Option<&str>| format!("could not write {target} ({})", os_error_text(e, name));
        let mut opened: Option<(fs::File, bool)> = None;
        for attempt in 0..2 {
            // Attempt 0 creates exclusively; if something is already there, attempt 1 opens THAT file (no O_CREAT, no O_TRUNC: the truncate waits
            // for the checks below).
            let mut options = fs::OpenOptions::new();
            options.write(true).custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW).mode(0o600);
            if attempt == 0 {
                options.create_new(true);
            }
            match options.open(&target) {
                Ok(f) => {
                    opened = Some((f, attempt == 0));
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Some(could_not(&e, Some(&target))),
            }
        }
        let Some((mut file, created)) = opened else {
            return Some(format!("could not write {target} (it kept being created by someone else)"));
        };
        let st = match file.metadata() {
            Ok(st) => st,
            Err(e) => return Some(could_not(&e, None)),
        };
        let ft = st.file_type();
        if ft.is_fifo() || ft.is_socket() || ft.is_block_device() {
            return Some(format!("could not write {target} (not a regular file)"));
        }
        if ft.is_file() && st.nlink() > 1 {
            return Some(hard_link_refusal(&target, st.nlink()));
        }
        let mut roots = vec![self.artifact_root().unwrap_or_default()];
        roots.extend(extra_roots.iter().cloned());
        let opened_path = match realpath(&format!("/proc/self/fd/{}", file.as_raw_fd())) {
            Ok(p) => p,
            Err(why) => {
                Self::discard(&target, &file, created);
                return Some(format!("{target} could not be resolved when it was opened ({why}), so iris wrote nothing to it"));
            }
        };
        // The denylist again on what was actually opened: a directory swapped for a link between the judgement and the open must not carry the
        // write into `~/.ssh`.
        if let Some(why) = self.sensitive_refusal(&opened_path, false, &roots) {
            Self::discard(&target, &file, created);
            return Some(why);
        }
        if let Some(root_real) = prepared.matched.as_deref() {
            if !inside(&opened_path, root_real) {
                Self::discard(&target, &file, created);
                return Some(format!("{target} resolved outside the artifact root when it was opened, so iris wrote nothing to it"));
            }
        }
        if ft.is_file() {
            if let Err(e) = file.set_len(0) {
                return Some(could_not(&e, None));
            }
        }
        clear_nonblocking(&file);
        if let Err(e) = file.write_all(data).and_then(|()| file.flush()) {
            return Some(could_not(&e, None));
        }
        None
    }
    /// `paths.write_out(path, data, outside_root, extra_roots, atomic=True, no_replace)` (P8-43, owed from P8-30): write `data` through a temp file beside the target (same
    /// directory, so the same containment; `O_EXCL`, mode 0600, `O_NOFOLLOW`), `fsync` it and move it into place, so a crash, a full disk or a kill leaves the OLD file or the NEW one
    /// and never a torn one. A symlink, a directory, a FIFO or a hard-linked regular file already at the target is refused as the plain write refuses it, and the temp is removed on
    /// every failure.
    ///
    /// `no_replace` is an atomic write that NEVER replaces: whatever exists at the target when the name is taken, a file, a link or a directory, is refused ([`is_exists_refusal`]), and
    /// the name is claimed with `link(2)` (or an exclusive create where the filesystem has no hard links) rather than `rename(2)`, so two writers that both checked the name first still
    /// cannot both win. The denylist judges the FINAL name, in the directory the temp was really opened in (the temp's own leading dot would otherwise be judged).
    #[must_use]
    pub fn write_out_atomic(&self, path: &str, data: &[u8], outside_root: bool, extra_roots: &[String], no_replace: bool) -> Option<String> {
        let prepared = self.prepared(path, false, outside_root, extra_roots);
        if let Some(e) = prepared.error {
            return Some(e);
        }
        let target = prepared.target.unwrap_or_default();
        if no_replace && fs::symlink_metadata(&target).is_ok() {
            return Some(format!("{target} {NO_REPLACE_WORDS}"));
        }
        if prepared.escaped || guards_a_foreign_file(data) {
            if let Some(e) = overwrite_refusal(&target, data) {
                return Some(e);
            }
        }
        if let Some(e) = atomic_refusal(&target) {
            return Some(e);
        }
        let could_not = |e: &io::Error| format!("could not write {target} ({})", os_error_text(e, None));
        // THE OPERATOR'S INTERRUPT (P8-48 review, MED-1): the Python's `finally` unlinks the temp on a `KeyboardInterrupt`, so the temp is registered with the interrupt scope (inert where none is
        // installed: the MCP server) BEFORE it is created, and the job below removes exactly the file this call made. It is registered first and told the identity under the same lock the
        // `open` runs under, so an interrupt that lands between the create and the note waits for the note. (Round 2, LOW-1: an interrupt that lands BEFORE the create is read under that
        // same lock. The handler sets the flag before the cleanup thread starts, so a job that ran and found nothing has the flag set by the time this lock is next taken, and a job that
        // has not run yet will take the lock after the create and find the note. Either way no file is made that nobody removes: the flag set parks this thread before the `open`, and
        // `register` itself parks a caller that finds the interrupt already taken.)
        let slot: Arc<Mutex<Option<TempIdentity>>> = Arc::new(Mutex::new(None));
        let cleanup = iris_proc::interrupt::register({
            let slot = Arc::clone(&slot);
            move || remove_recorded_temp(&slot)
        });
        let mut opened: Option<(fs::File, String)> = None;
        for _ in 0..4 {
            let temp = temp_beside(&target);
            let mut noted = slot.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if iris_proc::interrupt::in_progress() {
                // the lock is the job's too: parked while holding it, this thread would keep the one that ends the process waiting for it for good
                drop(noted);
                iris_proc::interrupt::park_forever();
            }
            match fs::OpenOptions::new().write(true).create_new(true).custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC).mode(0o600).open(&temp) {
                Ok(f) => {
                    *noted = f.metadata().ok().map(|m| TempIdentity { path: temp.clone(), dev: m.dev(), ino: m.ino() });
                    opened = Some((f, temp));
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Some(format!("could not write {target} ({})", os_error_text(&e, Some(&temp)))),
            }
        }
        let Some((mut file, temp)) = opened else {
            return Some(format!("could not write {target} (it kept being created by someone else)"));
        };
        // `finally: if atomic and created and not replaced: os.unlink(opened_name)`: from here on the temp is this call's and goes unless it was moved into place
        let mut moved = false;
        let outcome = (|| -> Option<String> {
            let st = match file.metadata() {
                Ok(st) => st,
                Err(e) => return Some(could_not(&e)),
            };
            let ft = st.file_type();
            if ft.is_fifo() || ft.is_socket() || ft.is_block_device() {
                return Some(format!("could not write {target} (not a regular file)"));
            }
            if ft.is_file() && st.nlink() > 1 {
                return Some(hard_link_refusal(&target, st.nlink()));
            }
            let mut roots = vec![self.artifact_root().unwrap_or_default()];
            roots.extend(extra_roots.iter().cloned());
            let opened_path = match realpath(&format!("/proc/self/fd/{}", file.as_raw_fd())) {
                Ok(p) => p,
                Err(why) => return Some(format!("{target} could not be resolved when it was opened ({why}), so iris wrote nothing to it")),
            };
            // THE NAME JUDGED IS THE FINAL ONE, in the directory the temp was really opened in
            let judged = join(&dirname(&opened_path), basename(&target));
            if let Some(why) = self.sensitive_refusal(&judged, false, &roots) {
                return Some(why);
            }
            if let Some(root_real) = prepared.matched.as_deref() {
                if !inside(&opened_path, root_real) {
                    return Some(format!("{target} resolved outside the artifact root when it was opened, so iris wrote nothing to it"));
                }
            }
            if ft.is_file() {
                if let Err(e) = file.set_len(0) {
                    return Some(could_not(&e));
                }
            }
            clear_nonblocking(&file);
            if let Err(e) = file.write_all(data).and_then(|()| file.flush()).and_then(|()| file.sync_all()) {
                return Some(could_not(&e));
            }
            if no_replace {
                if let Some(e) = publish_no_replace(&temp, &target) {
                    return Some(e);
                }
            } else if let Err(e) = fs::rename(&temp, &target) {
                return Some(format!("could not write {target} ({})", os_error_text_pair(&e, &temp, &target)));
            }
            moved = true;
            fsync_dir(&dirname(&target));
            None
        })();
        if !moved {
            let _ = fs::remove_file(&temp);
        }
        // the temp is gone or is the target: nothing is left for an interrupt to take back (the lock makes the job and this wait for each other)
        *slot.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        drop(cleanup);
        outcome
    }
}

/// The temp file one atomic write made, by the name it was given and the identity of the file the descriptor named when it was created.
struct TempIdentity {
    path: String,
    dev: u64,
    ino: u64,
}

/// The interrupt's job for [`Door::write_out_atomic`]: unlink the temp this call created, and only that file. The name must still lead to the same device and inode (a name that was
/// moved into place has left it, so the final file is never touched; a stranger's file made under the same name is never removed), and a regular file only. Runs on the cleanup thread
/// while the working thread may be mid-write or mid-move: every step is a no-op when the file is already gone, and the lock is the note's own (see the caller).
fn remove_recorded_temp(slot: &Mutex<Option<TempIdentity>>) {
    let Some(temp) = slot.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take() else { return };
    if let Ok(now) = fs::symlink_metadata(&temp.path) {
        if now.file_type().is_file() && (now.dev(), now.ino()) == (temp.dev, temp.ino) {
            let _ = fs::remove_file(&temp.path);
        }
    }
}

/// The words a `no_replace` refusal carries, so a caller can tell "something is already there" from every other write failure without parsing a path ([`is_exists_refusal`]).
pub const NO_REPLACE_WORDS: &str = "already exists, and iris will not replace it";

/// `paths.is_exists_refusal(err)`: true when `err` (a write error string) is a `no_replace` refusal: the name was taken.
#[must_use]
pub fn is_exists_refusal(err: &str) -> bool {
    err.contains(NO_REPLACE_WORDS)
}

/// `paths._temp_beside(target)`: a fresh temp name in the target's own directory (so the move is one rename). DERIVED FROM NOTHING IN THE TARGET: 22 bytes whatever the target is called,
/// so a target name that was legal (up to `NAME_MAX`, 255) can still be written atomically.
fn temp_beside(target: &str) -> String {
    let mut bytes = [0_u8; 6];
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        let _ = io::Read::read_exact(&mut f, &mut bytes);
    }
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let d = dirname(target);
    join(if d.is_empty() { "." } else { &d }, &format!(".iris-{hex}.tmp"))
}

/// `paths._atomic_refusal(target)`: why an atomic write must not replace what is at `target`. A rename swaps the NAME, so it would quietly replace a symlink (the plain write refuses to
/// follow one) and a directory is an error at the rename: both are refused up front, in the plain write's words, and a hard-linked regular file keeps its refusal.
fn atomic_refusal(target: &str) -> Option<String> {
    let st = fs::symlink_metadata(target).ok()?;
    if st.file_type().is_symlink() {
        return Some(format!("could not write {target} (it is a symbolic link, which iris never writes through)"));
    }
    if !st.file_type().is_file() {
        return Some(format!("could not write {target} (not a regular file)"));
    }
    (st.nlink() > 1).then(|| hard_link_refusal(target, st.nlink()))
}

/// `paths._publish_no_replace(temp, target)`: move the finished `temp` to `target` only if nothing is there. `link(2)` fails with EEXIST when the name is taken, which is the one atomic
/// no-replace there is; the temp is then removed by the caller. Where the filesystem has no hard links the name is claimed with an exclusive create and the temp renamed onto OUR
/// placeholder: a concurrent writer sees the placeholder and refuses, and only a crash in that gap leaves an empty file.
fn publish_no_replace(temp: &str, target: &str) -> Option<String> {
    match fs::hard_link(temp, target) {
        Ok(()) => {
            let _ = fs::remove_file(temp);
            None
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Some(format!("{target} {NO_REPLACE_WORDS}")),
        Err(e) => {
            // The placeholder path is for a filesystem with no hard links, and only while the temp is still there. An interrupt's job removes the temp by name: `link(2)` then answers
            // ENOENT, which is not "no hard links here", and a placeholder made now would be an EMPTY file at the target that a process ending before the next line leaves behind
            // (the next run would answer `already exists`).
            if fs::symlink_metadata(temp).is_err() {
                return Some(format!("could not write {target} ({})", os_error_text_pair(&e, temp, target)));
            }
            match fs::OpenOptions::new().write(true).create_new(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).mode(0o600).open(target) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Some(format!("{target} {NO_REPLACE_WORDS}")),
                Err(e) => return Some(format!("could not write {target} ({})", os_error_text(&e, Some(target)))),
            }
            if let Err(e) = fs::rename(temp, target) {
                let _ = fs::remove_file(target); // the placeholder this call made and could not fill
                return Some(format!("could not write {target} ({})", os_error_text_pair(&e, temp, target)));
            }
            None
        }
    }
}

/// `paths._fsync_dir`: make the rename itself durable. Best effort: the file's data is already synced.
fn fsync_dir(directory: &str) {
    if let Ok(d) = fs::File::open(if directory.is_empty() { "." } else { directory }) {
        let _ = d.sync_all();
    }
}

/// `os.set_blocking(fd, True)`: the open was `O_NONBLOCK` so a FIFO could not hang it; a regular file or a character device is written blocking.
fn clear_nonblocking(file: &fs::File) {
    let fd = file.as_raw_fd();
    // SAFETY: `fd` is the descriptor `file` owns for the length of this call, and `fcntl` with `F_GETFL`/`F_SETFL` touches no memory.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags >= 0 {
            libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK);
        }
    }
}

/// `os.makedirs(path, mode, exist_ok)` as CPython 3.10 does it: the leaf gets `mode`, a missing parent gets the default; `Err` carries the
/// file name the failing `mkdir` was given (the Python's `OSError.filename`).
pub fn makedirs(path: &str, mode: u32, exist_ok: bool) -> Result<(), (io::Error, String)> {
    let (mut head, mut tail) = (dirname(path), basename(path).to_string());
    if tail.is_empty() {
        tail = basename(&head).to_string();
        head = dirname(&head);
    }
    if !head.is_empty() && !tail.is_empty() && fs::metadata(&head).is_err() {
        match makedirs(&head, 0o777, exist_ok) {
            Ok(()) => {}
            Err((e, _)) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        if tail == "." {
            return Ok(());
        }
    }
    match fs::DirBuilder::new().mode(mode).create(path) {
        Ok(()) => Ok(()),
        Err(e) => {
            if !exist_ok || !fs::metadata(path).is_ok_and(|m| m.is_dir()) {
                return Err((e, path.to_string()));
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs.iter().map(|(k, v)| ((*k).to_string(), (*v).to_string())).collect()
    }

    #[test]
    fn commonpath_is_a_prefix_of_components_and_never_of_text() {
        assert!(inside("/a/b/c", "/a/b"));
        assert!(inside("/a/b", "/a/b"));
        assert!(!inside("/a/bc", "/a/b"), "root-evil is not inside root");
        assert!(inside("/anything", "/"));
        assert!(!inside("/a", "/a/b"));
        assert!(!inside("a/b", "/a"), "an absolute and a relative path are never inside one another");
    }

    #[test]
    fn the_sensitive_list_names_what_the_python_names() {
        let homes = vec!["/home/me".to_string()];
        let cause = |p: &str, dir: bool| sensitive_cause(p, dir, &homes);
        assert_eq!(cause("/home/me/.bashrc", false), Some("a dotfile or dot directory in the home directory"));
        assert_eq!(cause("/home/other/.ssh/id_rsa", false), Some("a dotfile or dot directory in a user's home directory"));
        assert_eq!(cause("/work/repo/.git/hooks/pre-commit", false), Some("a .git path"));
        assert_eq!(cause("/work/.github/workflows/ci.yml", false), Some("a CI workflow directory"));
        assert_eq!(cause("/etc/cron.d/x", false), Some("a system directory"));
        assert_eq!(cause("/lib64/x", false), Some("a system directory"));
        assert_eq!(cause("/var/spool/x", false), Some("a system directory"));
        assert_eq!(cause("/work/authorized_keys", false), Some("a file that is run or read by name"));
        assert_eq!(cause("/work/authorized_keys", true), None, "a DIRECTORY of that name is not the file");
        assert_eq!(cause("/tmp/x.png", false), None);
        assert_eq!(cause("/var/tmp/x.png", false), None);
        assert_eq!(cause("/home/me/docs/x.png", false), None);
        assert_eq!(cause("/ETC/x", false), Some("a system directory"), "casefolded, so a case-insensitive mount cannot fold a name past it");
    }

    #[test]
    fn the_artifact_root_follows_the_state_file_and_ignores_a_relative_override() {
        let e = env(&[("IRIS_SESSIONS", "/p/state/sessions.json"), ("HOME", "/h")]);
        assert_eq!(Door::new(&e).artifact_root_info().unwrap(), ("/p/state/artifacts".to_string(), "default"));
        let e = env(&[("IRIS_ARTIFACT_ROOT", "/r//x/../y"), ("HOME", "/h")]);
        assert_eq!(Door::new(&e).artifact_root_info().unwrap(), ("/r/y".to_string(), "env"));
        let e = env(&[("IRIS_ARTIFACT_ROOT", "rel"), ("IRIS_SESSIONS", "/p/s.json"), ("HOME", "/h")]);
        assert_eq!(Door::new(&e).artifact_root_info().unwrap(), ("/p/artifacts".to_string(), "default:env-relative-ignored"));
        let e = env(&[("HOME", "/h")]);
        assert_eq!(Door::new(&e).artifact_root_info().unwrap(), ("/h/.local/state/iris/artifacts".to_string(), "default"));
        let e = env(&[("IRIS_SESSIONS", "rel/s.json"), ("HOME", "/h")]);
        assert_eq!(Door::new(&e).artifact_root_info().unwrap(), ("/h/.local/state/iris/artifacts".to_string(), "default:state-relative-ignored"));
    }

    #[test]
    fn a_basic_refusal_comes_before_anything_is_resolved() {
        let e = env(&[("HOME", "/h"), ("IRIS_SESSIONS", "/p/s.json")]);
        let door = Door::new(&e);
        assert_eq!(door.out_refusal("", false, false, &[]).as_deref(), Some("an output path must be a non-empty string"));
        assert_eq!(door.out_refusal("a\0b", false, false, &[]).as_deref(), Some("an output path cannot contain a NUL byte"));
        assert_eq!(door.out_refusal("a/", false, false, &[]).as_deref(), Some("an output path must name a file, not a directory"));
        assert_eq!(door.out_refusal("a/..", false, false, &[]).as_deref(), Some("an output path must name a file, not '..'"));
    }

    #[test]
    fn the_kind_of_an_artifact_is_read_from_its_first_bytes() {
        assert_eq!(artifact_kind(b"\x89PNG\r\n\x1a\nrest"), Some("png"));
        assert_eq!(artifact_kind(b"\0\0\0\x18ftypmp42"), Some("mp4"));
        assert_eq!(artifact_kind(b"GIF89a"), Some("gif"));
        assert_eq!(artifact_kind(b"  {\"format\": 5}"), Some("json-flow"));
        assert_eq!(artifact_kind(br#"{"name": "a", "environment": 1, "bytes": 2}"#), Some("json-baseline"));
        assert_eq!(artifact_kind(b"hello"), None);
        assert_eq!(artifact_kind(br#"{"x": 1}"#), None);
    }
    /// The interrupt's job removes exactly the file the call made: the same name leading to another file (a stranger's, or the temp's name reused) is left alone, a name that was moved
    /// into place has no temp to remove (the final file is never touched), and a second run is a no-op.
    #[test]
    fn the_interrupt_job_removes_only_the_temp_it_recorded() {
        let dir = std::env::temp_dir().join(format!("iris-temp-job-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let note = |path: &std::path::Path| {
            let m = fs::metadata(path).unwrap();
            Mutex::new(Some(TempIdentity { path: path.to_string_lossy().into_owned(), dev: m.dev(), ino: m.ino() }))
        };
        // the recorded file goes, and asking twice is harmless
        let temp = dir.join(".iris-aaaaaaaaaaaa.tmp");
        fs::write(&temp, b"x").unwrap();
        let slot = note(&temp);
        remove_recorded_temp(&slot);
        assert!(!temp.exists());
        remove_recorded_temp(&slot);
        // a different file under the recorded name is not ours
        fs::write(&temp, b"mine").unwrap();
        let slot = note(&temp);
        // (moved aside, not removed: a freed inode number is handed out again, and the identity is only as good as the file being alive)
        fs::rename(&temp, dir.join("kept")).unwrap();
        fs::write(&temp, b"a stranger's").unwrap();
        remove_recorded_temp(&slot);
        assert_eq!(fs::read(&temp).unwrap(), b"a stranger's");
        // moved into place: the temp's name is gone, and the final file stays
        let (temp2, film) = (dir.join(".iris-bbbbbbbbbbbb.tmp"), dir.join("film.mp4"));
        fs::write(&temp2, b"film").unwrap();
        let slot = note(&temp2);
        fs::rename(&temp2, &film).unwrap();
        remove_recorded_temp(&slot);
        assert_eq!(fs::read(&film).unwrap(), b"film");
        // a link claim (the film's name made with link(2)) before the temp's own removal: the temp goes, the film stays
        let (temp3, film3) = (dir.join(".iris-cccccccccccc.tmp"), dir.join("film3.mp4"));
        fs::write(&temp3, b"film3").unwrap();
        let slot = note(&temp3);
        fs::hard_link(&temp3, &film3).unwrap();
        remove_recorded_temp(&slot);
        assert!(!temp3.exists());
        assert_eq!(fs::read(&film3).unwrap(), b"film3");
        // nothing recorded, nothing removed
        remove_recorded_temp(&Mutex::new(None));
        let _ = fs::remove_dir_all(&dir);
    }
}
