//! The upload door (`iris/uploads.py`, P7-30; ported at P8-38): a verb behind a session opt-in, a named root and a deny list that is iris's alone.
//!
//! **A LOCAL FILE IS READ INTO A PAGE THAT MAY BE REMOTE.** `DOM.setFileInputFiles` hands Chrome a path and Chrome makes it a `File` the page can read whole and keep. CDP validates NO
//! path (a nonexistent path, a directory and `/etc/hostname` all answer `{}`), so every check here is iris's and every one runs BEFORE the call is sent (I-6, T-18).
//!
//! * **The opt-in is the session's and it names a directory** (`session open --allow-uploads DIR`; the MCP face's `allow_uploads`): [`Judge::check_root`] makes the root the human's
//!   and hard (absolute, an existing directory, no `..`, stored as its REALPATH, never `/`, a home, a mount point, a credential location or iris's own state). Over MCP a root is
//!   honoured only if it equals or lies inside a root the human listed in `IRIS_UPLOAD_ROOTS` ([`root_allowed`], [`Judge::human_roots`]).
//! * **A path is judged on a string and then on `lstat`, never by reading the file, in ONE order** ([`Judge::check_path`]): the shape, the deny list on the joined string (a denied path is
//!   never looked up), a strict realpath, containment by component, the deny list on the realpath, then regular file, one name, within the cap ([`stat_refusal`]). Whatever is not
//!   provably a regular file inside the root is the one cause `not-in-root`: no existence oracle over the box.
//! * **No path is re-resolved after it is judged** (security audit of 2026-12-07, finding 2; the frozen Python has the gap): the realpath is a string, and `lstat` and `open` of a string follow every
//!   parent the kernel finds at that moment, so a directory swapped for a link (and back) between the judgement and the use handed a page a file outside the root. The look at the file
//!   ([`Judge::check_path`]) and the open ([`verify_open`]) both walk the realpath from `/` one component at a time, each `openat(O_NOFOLLOW | O_DIRECTORY)` relative to the one before, so a
//!   component that is a link when its step runs is an error and nothing is followed.
//! * **The last look** ([`verify_open`]) opens each file that way, `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`, `fstat`s the DESCRIPTOR and refuses unless it is the same device and inode, still
//!   regular, still one link, still within the cap, and its path still resolves to itself. It judges the name the descriptor was opened by for the 8.3 shape too.
//! * **The page is given a PRIVATE COPY, never the caller's file** ([`Judge::stage`]): Chrome keeps the size and mtime it saw and re-opens the PATH when the page reads the `File`, so the
//!   bytes are copied from the descriptor the last look checked (never the path again) into a 0600 file in a 0700 directory under the session's artifact directory, and Chrome is
//!   handed THAT path. The copies go when the session closes or is reaped (`iris_state::partials::discard_staging`).
//! * **What is reported is read back** ([`Judge::upload`]): the input's own `files` in iris's isolated world, names and sizes. A page that cleared it or rewrote it is
//!   `unverified:upload-readback`, never `uploaded`.
//!
//! **What differs from the frozen Python, and why it is the stricter side every time.** (1) A path whose realpath has a component that is not UTF-8 is `not-in-root` here (the
//! Python carries a surrogate escape through and replaces it with `_` in the copy's name). (2) The accounts a root must not contain are read from `/etc/passwd` and the globs, as
//! `dirs::passwd_home` reads it, where the Python asks `pwd.getpwall()` (NSS, so an LDAP home is invisible here). (3) The NTFS 8.3 short-name rule, which the Python lacks: `Door::sensitive`
//! carries it for a DIRECTORY component shaped `NAME~N` (the write door added it at P8-30), and this door adds it for the FINAL component too ([`SHORT_NAME_CAUSE`]), because an upload READS a file
//! that exists and on a Windows volume `CREDEN~1.JSO` is `credentials.json`; it is judged on the text, on the realpath and on the opened descriptor's name, and each is a `credential` here.
//! (3b) The parent-swap race above is closed here and open in the Python. (3c) The reaper's discards (`iris_state::partials`) open the artifact directory `O_NOFOLLOW`. (4) Chrome's own refusal of the call is worded
//! `DOM.setFileInputFiles failed (<code>): <message>` where the Python prints the error dict; the state, the cause and `page_can_read: false` are the same.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use iris_script::unicode::{cps_of, nfkc, string_of};
use iris_script::unicode_tables::FORMAT;
use iris_state::contain::{basename, dirname, normpath};
use iris_state::dirs::{self, Env, Platform};
use iris_state::outpath::{inside, realpath, short_name_shaped, Door};
use iris_verdict::numeric::{self, Cast, Number};
use iris_verdict::{pystr, text, Value};
use ring::digest;

use crate::act::dialogs::{dialog_step, refused_dialog_open};
use crate::act::acts::StepHooks;
use crate::act::gate::describe_ref;
use crate::act::readbacks::on_element;
use crate::act::steps::{scrub_typed, step_result};
use crate::act::vocab::DIALOG_UNCONFIRMED_STATE;
use crate::act::{truthy, vs, Drive, Raise, R};
use crate::observe::{self, RefTable};
use crate::pydict;

pub const DEFAULT_MAX_MB: i64 = 25;
pub const MIN_MB: i64 = 1;
pub const MAX_MB: i64 = 256;
pub const MAX_FILES: usize = 8;
pub const MIB: i64 = 1024 * 1024;

/// Why a FILE name shaped `NAME~N` or `NAME~N.EXT` is never uploaded. NOT in the frozen Python (which has no 8.3 rule at all), and wider than the write door's own: that one judges the
/// directories on the way, because a file it is about to CREATE cannot be an alias, while an upload READS one that exists, and on a Windows volume the kernel answers `CREDEN~1.JSO` with
/// the contents of `credentials.json` and neither `realpath` nor the descriptor's own path turns the alias back into the name the deny list knows.
pub const SHORT_NAME_CAUSE: &str = "a name shaped like an NTFS 8.3 short name (NAME~N), which can spell a credential file the name list does not recognise";

/// The longest path string iris will judge (Linux `PATH_MAX`).
pub const PATH_LIMIT: usize = 4096;

/// The states this module answers, each a row in `arms.STATE_ARMS` (and `uploaded` in `arms.OK_STATES`).
pub const UPLOADED: &str = "uploaded";
pub const OFF: &str = "refused:uploads-off";
pub const BAD_ROOT: &str = "refused:upload-root";
pub const NOT_ALLOWED: &str = "refused:upload-root-not-allowed";
pub const CREDENTIAL: &str = "refused:credential-path";
pub const BAD_PATH: &str = "refused:upload-path";
pub const BAD_TARGET: &str = "unverified:upload-target";
pub const DISPATCH_FAILED: &str = "unverified:upload-dispatch";
pub const READBACK: &str = "unverified:upload-readback";

/// The closed vocabulary of `cause` on a refusal.
pub const CAUSES: &[&str] = &["bad-path", "not-in-root", "not-regular", "hard-link", "too-large", "too-many", "none-given", "changed", "multiple", "credential", "staging", "stage-full"];

/// Roots shallower than this (counted in components of the realpath) are refused: `/mnt`, `/mnt/c`, `/var`, `/srv`, `/snap` and `/home` are not a place a human writes pictures to be uploaded.
pub const MIN_ROOT_DEPTH: usize = 3;

/// The variable of the MCP SERVER's process (set by the human who starts it, `:` separated) that lists the roots an MCP caller may name.
pub const ROOTS_ENV: &str = "IRIS_UPLOAD_ROOTS";

/// A temp directory shared with every other user and process on the box.
const SHARED_TEMP: [&str; 3] = ["/tmp", "/var/tmp", "/dev/shm"];

/// The directory of a session's private copies, inside its artifact directory.
pub const STAGE_DIRNAME: &str = iris_state::partials::UPLOADS_DIRNAME;

/// The most staged bytes a session keeps on disk across its inputs.
pub const STAGE_TOTAL_BYTES: i64 = 1024 * MIB;

/// How long iris lets the page's own `input` and `change` handlers run before it reads the input back.
pub const READBACK_WAIT: f64 = 0.15;

/// The longest iris waits for one CDP call of this verb.
pub const CALL_TIMEOUT: f64 = 10.0;

/// What Chrome says when it ANSWERED `DOM.setFileInputFiles` with an error: it delivered nothing. Any other failure of the call (a timeout, a closed pipe) leaves delivery UNKNOWN.
const CDP_REFUSED: &str = "DOM.setFileInputFiles failed";

/// What an input is, read in iris's isolated world (`this` is the DOM node as the browser has it, so a page that redefined `type`, `files` or `disabled` on its own wrapper cannot move a reading).
pub const FACTS_JS: &str = "
function(){
  var el = this;
  var tag = (el.tagName || \"\").toLowerCase();
  var root = el.getRootNode ? el.getRootNode() : null;
  var shadow = (root && root.nodeType === 11 && root.host) ? (root.mode || \"open\") : null;
  return JSON.stringify({
    file: tag === \"input\" && el.type === \"file\",
    disabled: !!(el.matches && el.matches(\":disabled\")),
    multiple: !!el.multiple,
    directory: !!(el.webkitdirectory),
    shadow: shadow
  });
}
";

/// What the input HOLDS, names and sizes only, after the call.
pub const READBACK_JS: &str = "
function(){
  var f = this.files || [];
  var out = [];
  for (var i = 0; i < f.length && i < 64; i++) out.push([f[i].name, f[i].size]);
  return JSON.stringify({n: f.length, files: out, connected: !!this.isConnected});
}
";

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

fn pr(x: &str, limit: usize) -> String {
    text::printable(x, Some(limit)).into_string()
}

fn is_abs(p: &str) -> bool {
    p.starts_with('/')
}

/// `os.path.join(a, b)`.
fn pjoin(a: &str, b: &str) -> String {
    if is_abs(b) {
        b.to_string()
    } else if a.is_empty() || a.ends_with('/') {
        format!("{a}{b}")
    } else {
        format!("{a}/{b}")
    }
}

/// `type(exc).__name__` of an `OSError`, for the sentences that print it.
fn os_name(e: &io::Error) -> &'static str {
    match e.kind() {
        io::ErrorKind::NotFound => "FileNotFoundError",
        io::ErrorKind::AlreadyExists => "FileExistsError",
        io::ErrorKind::PermissionDenied => "PermissionError",
        io::ErrorKind::NotADirectory => "NotADirectoryError",
        io::ErrorKind::IsADirectory => "IsADirectoryError",
        _ => "OSError",
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
// the number and the refusal
// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

/// `cap_mb(value)`: `(mb, note)`, the per-file cap in MiB. A non-finite or non-numeric value is the DEFAULT, never a bound. `None` is "not given": the default, with nothing to say.
#[must_use]
pub fn cap_mb(value: Option<&Value>) -> (i64, Option<String>) {
    let Some(value) = value else { return (DEFAULT_MAX_MB, None) };
    match numeric::clamped("max_upload_mb", value, Number::Int(DEFAULT_MAX_MB), Number::Int(MIN_MB), Number::Int(MAX_MB), Cast::Int, true) {
        Ok(c) => (
            match c.value {
                Number::Int(i) => i,
                Number::Float(f) => f as i64,
            },
            c.note,
        ),
        Err(_) => (DEFAULT_MAX_MB, None),
    }
}

/// `refusal(state, cause, reason, **extra)`: a refusal as data. Every one dispatched nothing.
#[must_use]
pub fn refusal(state: &str, cause: &str, reason: &str, extra: Vec<(&str, Value)>) -> Value {
    let mut out = Value::Dict(vec![("state".to_string(), s(state)), ("cause".to_string(), s(cause)), ("reason".to_string(), s(reason))]);
    for (k, v) in extra {
        out.insert(k, v);
    }
    out
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
// the deny list: a name list is defence in depth, NEVER the control (the control is the root)
// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

/// A directory component that is a credential or configuration store of a tool that keeps secrets in it.
const SECRET_DIRS: &[&str] = &[
    ".ssh", ".gnupg", ".gpg", ".aws", ".azure", ".kube", ".docker", ".gcloud", ".password-store", ".mozilla", ".thunderbird", ".claude", ".terraform.d", ".vault-token", ".oci", ".bluemix", ".ibmcloud",
    ".docker-credentials", ".config-keys", ".git", ".vercel", ".netlify", ".wrangler", "com.vercel.cli", ".sops",
];

/// `(parent, child)` component pairs: a directory that is only a secret store under that parent.
const SECRET_PAIRS: &[(&str, &str)] = &[
    (".config", "iris"),
    (".cache", "iris"),
    (".config", "gcloud"),
    (".config", "gh"),
    (".config", "op"),
    (".config", "rclone"),
    (".config", "doctl"),
    (".config", "google-chrome"),
    (".config", "chromium"),
    (".config", "bravesoftware"),
    (".config", "microsoft-edge"),
    (".config", "opera"),
    (".config", "vivaldi"),
    (".config", "firefox"),
    (".config", "helm"),
    (".config", "pip"),
    (".config", "netlify"),
    (".config", "wrangler"),
    (".config", ".wrangler"),
    (".config", "vercel"),
    (".local", "keyrings"),
    ("share", "keyrings"),
    ("snap", "chromium"),
    ("snap", "firefox"),
    ("system32", "config"),
];

/// A directory (or file) named for what it holds. Exact names: `monkeys` and `privately` are not these.
const SECRET_DIR_NAMES: &[&str] = &["secrets", "secret", "credentials", "credential", "private", "keys", "private-keys", "private_keys", "passwords"];
const SECRET_DIR_NAME_DOT: &str = ".private";
const SECRET_DIR_NAME_PASSWORD: &str = "password";

/// A Windows directory that holds credentials, keys or a vault when it sits under `AppData`.
const WIN_STORE_DIRS: &[&str] = &["credentials", "protect", "protected", "vault", "crypto", "systemcertificates"];

/// A file whose whole name is a credential, a password database or a browser's store.
const SECRET_NAMES: &[&str] = &[
    ".netrc", "_netrc", ".pgpass", ".my.cnf", ".pypirc", ".npmrc", ".yarnrc", ".yarnrc.yml", ".terraformrc", ".git-credentials", ".gitconfig", ".s3cfg", ".boto", ".dockercfg", ".vault-token", ".htpasswd",
    "htpasswd", "shadow", "shadow-", "gshadow", "gshadow-", "passwd", "passwd-", "master.passwd", "sudoers", "secrets", "secret", "authinfo", ".authinfo", ".authinfo.gpg", "kubeconfig", "kube_config", "cookies",
    "cookies.sqlite", "cookies.sqlite-wal", "cookies-journal", "login data", "login data-journal", "web data", "local state", "logins.json", "key4.db", "key3.db", "cert9.db", "cert8.db", "signons.sqlite",
    "formhistory.sqlite", "history", "secring.gpg", "pubring.kbx", "trustdb.gpg", "terraform.tfstate", ".terraform.tfstate.lock.info", "wallet.dat", "auth.json", "ntds.dit", "ntuser.ini", "usrclass.dat", "sam",
    "system",
];

/// An extension that is key material, a keystore or a password vault.
const SECRET_EXTENSIONS: &[&str] = &[
    ".pem", ".key", ".p12", ".pfx", ".kdbx", ".kdb", ".keystore", ".jks", ".ppk", ".gpg", ".pgp", ".keychain", ".keychain-db", ".p8", ".der", ".asc", ".pkcs12", ".pkcs8", ".ovpn", ".rdp", ".tfvars", ".tfstate",
    ".wallet",
];

const KEY_PREFIXES: &[&str] = &["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "ssh_host_", "ntuser.dat"];

/// A backup, swap or editor-copy spelling of any of the above (`id_rsa.bak`, `.env~`, `secrets.yml.old`).
const BACKUP_SUFFIXES: &[&str] = &["~", ".bak", ".old", ".orig", ".swp", ".swo", ".save", ".sav", ".backup", ".tmp"];

/// The words of `_WORD`, each a whole word bounded by a separator or an end of the name, so `environment.txt`, `secretary.pdf` and `credit.txt` are not caught.
const WORDS: &[&str] = &[
    "secret", "secrets", "credential", "credentials", "creds", "password", "passwords", "passwd", "apikey", "apikeys", "api_key", "api-key", "api_keys", "api-keys", "private_key", "private-key", "private_keys",
    "private-keys",
];

fn is_cf(cp: u32) -> bool {
    FORMAT.binary_search_by(|&(a, b)| if cp < a { std::cmp::Ordering::Greater } else if cp > b { std::cmp::Ordering::Less } else { std::cmp::Ordering::Equal }).is_ok()
}

fn is_cc(cp: u32) -> bool {
    cp <= 0x1F || (0x7F..=0x9F).contains(&cp)
}

fn casefold_cps(cps: &[u32]) -> Vec<u32> {
    let mut out = Vec::with_capacity(cps.len());
    for &cp in cps {
        match char::from_u32(cp) {
            Some(c) => out.extend(pystr::casefold(&c.to_string()).chars().map(|f| f as u32)),
            None => out.push(cp),
        }
    }
    out
}

/// `_fold(part)`: one path component as the deny list compares it: NFKC and casefolded (a full-width `ｓｅｃｒｅｔｓ` is `secrets`), format and control characters removed (a zero-width space
/// cannot split a word), and trailing spaces and dots stripped (`id_rsa. ` is `id_rsa` to a Windows share and a careless shell). Idempotent.
#[must_use]
pub fn fold(part: &str) -> String {
    let first = nfkc(&casefold_cps(&cps_of(part)));
    let kept: Vec<u32> = first.into_iter().filter(|&c| !is_cf(c) && !is_cc(c)).collect();
    let mut out = nfkc(&casefold_cps(&kept));
    let lead = out.iter().take_while(|&&c| c == 0x20).count();
    out.drain(..lead);
    while out.last().is_some_and(|&c| c == 0x20 || c == 0x2E) {
        out.pop();
    }
    string_of(&out)
}

/// `_variants(leaf)`: `leaf` and the names it is a backup, swap or editor copy of: `.id_rsa.swp` is also `.id_rsa` and `id_rsa`.
fn variants(leaf: &str) -> Vec<String> {
    let mut seen: Vec<String> = Vec::new();
    let mut cur = leaf.to_string();
    for _ in 0..4 {
        if !cur.is_empty() && !seen.contains(&cur) {
            seen.push(cur.clone());
        }
        let mut stepped = false;
        for suffix in BACKUP_SUFFIXES {
            if cur.ends_with(suffix) && cur.len() > suffix.len() {
                cur = cur[..cur.len() - suffix.len()].trim_end_matches([' ', '.']).to_string();
                stepped = true;
                break;
            }
        }
        if !stepped {
            break;
        }
    }
    let mut more: Vec<String> = Vec::new();
    for name in &seen {
        for alt in [name.trim_start_matches('.'), name.trim_matches('#')] {
            if !alt.is_empty() && !seen.iter().any(|x| x == alt) && !more.iter().any(|x| x == alt) {
                more.push(alt.to_string());
            }
        }
    }
    seen.extend(more);
    seen
}

/// Python's `$` (no MULTILINE): the end of the string, or just before a final newline.
fn dollar(rest: &str) -> bool {
    rest.is_empty() || rest == "\n"
}

/// `_DOTENV.search`: `^\.env([._\-].*)?$|\.env$`.
fn dotenv(part: &str) -> bool {
    if let Some(rest) = part.strip_prefix(".env") {
        if dollar(rest) {
            return true;
        }
        if rest.starts_with(['.', '_', '-']) {
            // `.*` takes no newline, and `$` allows ONE at the very end
            let tail = &rest[1..];
            let body = tail.strip_suffix('\n').unwrap_or(tail);
            if !body.contains('\n') {
                return true;
            }
        }
    }
    // `\.env$` anywhere
    part.strip_suffix('\n').unwrap_or(part).ends_with(".env") || part.ends_with(".env")
}

fn is_sep(c: char) -> bool {
    matches!(c, '.' | '_' | '-') || pystr::is_space(c)
}

/// `_WORD.search`: `(^|[._\-\s])(secrets?|credentials?|creds|passwords?|passwd|apikeys?|api[_\-]keys?|private[_\-]keys?)([._\-\s]|$)`.
fn word(part: &str) -> bool {
    let starts: Vec<usize> = std::iter::once(0).chain(part.char_indices().filter(|&(_, c)| is_sep(c)).map(|(i, c)| i + c.len_utf8())).collect();
    for at in starts {
        let rest = &part[at..];
        for w in WORDS {
            if let Some(tail) = rest.strip_prefix(w) {
                if tail.is_empty() || dollar(tail) || tail.chars().next().is_some_and(is_sep) {
                    return true;
                }
            }
        }
    }
    false
}

/// `_HISTORY.match`: `^\.[a-z0-9_\-]*history$`.
fn history(name: &str) -> bool {
    let body = name.strip_suffix('\n').unwrap_or(name);
    let Some(rest) = body.strip_prefix('.') else { return false };
    let Some(mid) = rest.strip_suffix("history") else { return false };
    mid.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

/// `_SECRET_FILE.search`: `^appsettings(\.[^.]+)?\.json$|^service[-_ ]?account[^/]*\.json$|^kube[-_]?config`.
fn secret_file(name: &str) -> bool {
    let body = name.strip_suffix('\n').unwrap_or(name);
    if let Some(rest) = body.strip_prefix("appsettings") {
        if rest == ".json" {
            return true;
        }
        if let Some(mid) = rest.strip_prefix('.').and_then(|r| r.strip_suffix(".json")) {
            if !mid.is_empty() && !mid.contains('.') {
                return true;
            }
        }
    }
    if let Some(rest) = name.strip_prefix("service") {
        let rest = rest.strip_prefix(['-', '_', ' ']).unwrap_or(rest);
        let rest2 = rest.strip_prefix("account");
        let alt = name.strip_prefix("service").and_then(|r| r.strip_prefix("account"));
        for r in [rest2, alt].into_iter().flatten() {
            let b = r.strip_suffix('\n').unwrap_or(r);
            if let Some(mid) = b.strip_suffix(".json") {
                if !mid.contains('/') {
                    return true;
                }
            }
        }
    }
    if let Some(rest) = name.strip_prefix("kube") {
        let rest = rest.strip_prefix(['-', '_']).unwrap_or(rest);
        if rest.starts_with("config") || name.strip_prefix("kube").is_some_and(|r| r.starts_with("config")) {
            return true;
        }
    }
    false
}

/// `_PROFILE_DIR.match`: `^iris-[a-z]+(-[a-z]+)*-[a-z0-9_]{8}$`, a Chrome profile directory made by iris. NOT any name that starts with `iris-`: `iris-logo.png` is a picture.
fn profile_dir(part: &str) -> bool {
    let body = part.strip_suffix('\n').unwrap_or(part);
    let Some(rest) = body.strip_prefix("iris-") else { return false };
    let segs: Vec<&str> = rest.split('-').collect();
    let Some((last, head)) = segs.split_last() else { return false };
    !head.is_empty()
        && head.iter().all(|seg| !seg.is_empty() && seg.chars().all(|c| c.is_ascii_lowercase()))
        && last.chars().count() == 8
        && last.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// `_name_class(part)`: the class of ONE casefolded component by its NAME, as a file or as a directory.
fn name_class(part: &str) -> Option<&'static str> {
    if SECRET_DIR_NAMES.contains(&part) || part == SECRET_DIR_NAME_DOT || part == SECRET_DIR_NAME_PASSWORD {
        return Some("a directory or file named for secrets, credentials or keys");
    }
    if dotenv(part) {
        return Some("a dotenv file");
    }
    if word(part) {
        return Some("a credentials, secrets or passwords file");
    }
    if KEY_PREFIXES.iter().any(|p| part.starts_with(p)) {
        return Some("private key material");
    }
    None
}

/// `_class_of(parts)`: the name class of a path given as folded components. EVERY component is judged, not only the last: a directory named `secrets`, `credentials`, `private`, `keys` or
/// `.ssh` makes everything under it denied, above the root as well as inside it. The extension, history and exact-file-name rules are the LEAF's.
fn class_of(parts: &[String]) -> Option<&'static str> {
    for (index, part) in parts.iter().enumerate() {
        let part = part.as_str();
        if SECRET_DIRS.contains(&part) {
            return Some("a key, credential or cloud-provider directory");
        }
        if index > 0 && SECRET_PAIRS.iter().any(|&(a, b)| a == parts[index - 1] && b == part) {
            return Some("an application's credential or browser-profile directory");
        }
        if (part == "state" || part == "share") && index > 0 && index + 1 < parts.len() && parts[index - 1] == ".local" && parts[index + 1] == "iris" {
            return Some("iris's own state");
        }
        if profile_dir(part) {
            return Some("a Chrome profile directory made by iris");
        }
        if WIN_STORE_DIRS.contains(&part) && parts[..index].iter().any(|p| p == "appdata") {
            return Some("a Windows credential or key store");
        }
        if index + 1 < parts.len() {
            if let Some(named) = name_class(part) {
                return Some(named);
            }
        }
    }
    let leaf = parts.last()?;
    for name in variants(leaf) {
        if let Some(named) = name_class(&name) {
            return Some(named);
        }
        if SECRET_NAMES.contains(&name.as_str()) || secret_file(&name) {
            return Some("a credential, password database or browser store");
        }
        if SECRET_EXTENSIONS.iter().any(|e| name.ends_with(e)) {
            return Some("key material, a keystore or a password vault");
        }
        if history(&name) {
            return Some("a shell or tool history file");
        }
    }
    None
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
// the file-system facts a judgement reads
// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

fn control(value: &str) -> bool {
    value.chars().any(|c| (c as u32) < 0x20 || c as u32 == 0x7F)
}

/// `_utf8(value)`: Chrome names a file in UTF-8, so a lone surrogate (which only a JSON string can carry) is not a path.
fn utf8(value: &str) -> bool {
    !cps_of(value).iter().any(|c| (0xD800..0xE000).contains(c))
}

/// `os.path.realpath(path, strict=True)`: every component must exist, a loop is an error.
fn realpath_strict(path: &str) -> Option<String> {
    // `posixpath._joinrealpath` skips an empty or `.` component, so `a.txt/` and `a.txt/.` name `a.txt` there; `canonicalize` asks the kernel, which answers ENOTDIR for both
    let mut flat = String::from(if is_abs(path) { "/" } else { "" });
    for part in path.split('/').filter(|p| !p.is_empty() && *p != ".") {
        if !flat.is_empty() && !flat.ends_with('/') {
            flat.push('/');
        }
        flat.push_str(part);
    }
    if flat.is_empty() {
        flat.push('.');
    }
    fs::canonicalize(flat).ok().and_then(|p| p.to_str().map(str::to_string))
}

/// What `fstatat` said about a name, the fields the door judges.
struct Looked {
    mode: u32,
    nlink: u64,
    size: i64,
    dev: u64,
    ino: u64,
}

fn cstr(name: &str) -> io::Result<CString> {
    CString::new(name).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))
}

fn opened(fd: libc::c_int) -> io::Result<OwnedFd> {
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just returned by `open` or `openat` and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The directory descriptor of the PARENT of `real` and the final name, reached ONE COMPONENT AT A TIME from `/`, each opened `O_PATH | O_NOFOLLOW | O_DIRECTORY` relative to the one before.
/// `O_PATH`, not `O_RDONLY`: path resolution (the frozen Python's `lstat` and `open`) needs only SEARCH on a directory, and an `O_RDONLY` open needs READ too, so a root under a directory
/// of mode 0311 was refused as "not in root". `O_DIRECTORY` stays, because `O_PATH | O_NOFOLLOW` alone opens a link itself; `openat` and `fstatat` take an `O_PATH` descriptor.
/// `real` is a realpath (`canonicalize`), so no component is a link when it is judged; this is what makes that true when it is USED. A path string is re-resolved by the kernel at every
/// use, so a directory swapped for a link between the judgement and the open (or swapped in and back out around it) was followed by `lstat` and `open` alike. A descriptor is not
/// re-resolved: a component that is a link at the moment its step runs is `ELOOP`, never followed, and one swapped AFTER its step is a directory the walk already holds. Nothing outside the
/// path that was judged can be reached, whatever happens to the names above it.
fn walk_to_parent(real: &str) -> io::Result<(OwnedFd, String)> {
    let mut names: Vec<&str> = real.split('/').filter(|c| !c.is_empty()).collect();
    let Some(leaf) = names.pop() else { return Err(io::Error::from_raw_os_error(libc::EINVAL)) };
    if !real.starts_with('/') || names.iter().chain(std::iter::once(&leaf)).any(|c| *c == "." || *c == "..") {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    let slash = cstr("/")?;
    // SAFETY: `slash` is a valid NUL-terminated path for the length of the call.
    let mut dir = opened(unsafe { libc::open(slash.as_ptr(), libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) })?;
    for name in names {
        let c = cstr(name)?;
        // SAFETY: `dir` is an open directory descriptor and `c` a valid NUL-terminated name.
        dir = opened(unsafe { libc::openat(dir.as_raw_fd(), c.as_ptr(), libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) })?;
    }
    Ok((dir, leaf.to_string()))
}

/// `lstat(real)` with no link followed ANYWHERE on the way ([`walk_to_parent`]), then `fstatat(AT_SYMLINK_NOFOLLOW)` on the last name.
fn lstat_walked(real: &str) -> io::Result<Looked> {
    let (dir, leaf) = walk_to_parent(real)?;
    let c = cstr(&leaf)?;
    // SAFETY: an all-zero `stat` is a valid value for the call to fill in.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `dir` is open, `c` is NUL-terminated and `st` is a writable `stat`.
    if unsafe { libc::fstatat(dir.as_raw_fd(), c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
        return Err(io::Error::last_os_error());
    }
    #[allow(clippy::unnecessary_cast, clippy::cast_lossless)]
    Ok(Looked { mode: st.st_mode as u32, nlink: st.st_nlink as u64, size: st.st_size as i64, dev: st.st_dev as u64, ino: st.st_ino as u64 })
}

/// Open `real` for reading the way the last look needs it (`O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`), through [`walk_to_parent`], so a link in any component is an error and not a
/// detour.
fn open_walked(real: &str) -> io::Result<File> {
    let (dir, leaf) = walk_to_parent(real)?;
    let c = cstr(&leaf)?;
    // SAFETY: `dir` is open and `c` is a valid NUL-terminated name.
    let fd = opened(unsafe { libc::openat(dir.as_raw_fd(), c.as_ptr(), libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC) })?;
    Ok(File::from(fd))
}

/// `os.path.realpath(path)` (non-strict), or the path as given when it cannot be resolved at all.
fn real_or(path: &str) -> String {
    realpath(path).unwrap_or_else(|_| path.to_string())
}

/// `os.path.ismount(path)` (CPython 3.10): a directory whose device differs from its parent's, or that is its own parent.
fn ismount(path: &str) -> bool {
    let Ok(s1) = fs::symlink_metadata(path) else { return false };
    if s1.file_type().is_symlink() {
        return false;
    }
    let Ok(s2) = fs::symlink_metadata(pjoin(path, "..")) else { return false };
    s1.dev() != s2.dev() || s1.ino() == s2.ino()
}

/// `_mount_points()`: the mount points of this box, from `/proc/self/mountinfo` (field 5, octal escapes decoded).
fn mount_points() -> Vec<String> {
    let Ok(bytes) = fs::read("/proc/self/mountinfo") else { return Vec::new() };
    let text = String::from_utf8_lossy(&bytes);
    text.lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            (fields.len() > 4).then(|| unescape_octal(fields[4]))
        })
        .collect()
}

/// `re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), field)`.
fn unescape_octal(field: &str) -> String {
    let b: Vec<char> = field.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == '\\' && i + 3 < b.len() && b[i + 1..i + 4].iter().all(|c| ('0'..='7').contains(c)) {
            let n = b[i + 1..i + 4].iter().fold(0_u32, |acc, c| acc * 8 + (*c as u32 - '0' as u32));
            out.push(char::from_u32(n).unwrap_or('\u{fffd}'));
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

/// The entries of `dir` a `glob` `*` would match (no leading dot), sorted, as full paths.
fn glob_star(dir: &str) -> Vec<String> {
    let Ok(rd) = fs::read_dir(dir) else { return Vec::new() };
    let mut names: Vec<String> = rd.flatten().filter_map(|e| e.file_name().into_string().ok()).filter(|n| !n.starts_with('.')).collect();
    names.sort();
    names.into_iter().map(|n| pjoin(dir, &n)).collect()
}

/// `os.getuid()`.
fn getuid() -> u32 {
    // SAFETY: `getuid` has no arguments and cannot fail.
    unsafe { libc::getuid() }
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
// the judge: everything that reads the environment
// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

/// What one path judged and what it is: `real` is the realpath, inside the root, of a regular file with one name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked {
    pub real: String,
    pub base: String,
    pub size: i64,
    pub dev: u64,
    pub ino: u64,
}

/// One private copy: the name the page sees, the path Chrome is handed, its size and its SHA-256.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Staged {
    pub name: String,
    pub path: String,
    pub size: i64,
    pub sha256: String,
}

/// The judgements that read the process's world: its environment (iris's own locations, the homes), the platform and the checkout the front runs from.
pub struct Judge<'e> {
    env: &'e dyn Env,
    platform: Platform,
    checkout: Option<String>,
}

impl<'e> Judge<'e> {
    #[must_use]
    pub fn new(env: &'e dyn Env, platform: Platform, checkout: Option<String>) -> Judge<'e> {
        Judge { env, platform, checkout }
    }

    fn door(&self) -> Door<'e> {
        Door::new(self.env)
    }

    /// `iris_locations()`: every directory or file that is iris's own state on THIS box, absolute and as the environment says. COMPUTED on each call, never remembered: the sessions file's
    /// directory and the artifact root beside it, the servers state, the credentials override, the flows and sandboxes files and the baseline directory all move with their environment
    /// variables, and so does the artifact root every `--out` lands in, which is NOT beside the sessions file once `IRIS_ARTIFACT_ROOT` is set. The checkout iris runs from is iris's too.
    #[must_use]
    pub fn iris_locations(&self) -> Vec<String> {
        let mut found: Vec<String> = Vec::new();
        let mut add = |where_: Option<String>| {
            // `/` is skipped: an artifact root of `/` names no state of iris's, it names the whole box, and `check_root` refuses `/` and anything shallow on its own account
            if let Some(w) = where_ {
                if is_abs(&w) && w != "/" && !found.contains(&w) {
                    found.push(w);
                }
            }
        };
        let door = self.door();
        add(dirs::sessions_file(self.platform, self.env).ok().map(|p| dirname(&p)));
        add(Some(door.artifacts_root()));
        add(door.artifact_root().ok());
        add(dirs::servers_file(self.platform, self.env).ok().map(|p| dirname(&p)));
        // `credentials.config_path()`: XDG_CONFIG_HOME as the box says it (even a relative one), else `~/.config`
        let cred_base = self.env.get("XDG_CONFIG_HOME").filter(|b| !b.is_empty()).unwrap_or_else(|| door.expand_home("/.config"));
        add(Some(pjoin(&cred_base, "iris")));
        let config = dirs::config_dir(self.platform, self.env).ok();
        add(config.as_ref().map(|c| format!("{c}/flows")));
        add(config.as_ref().map(|c| format!("{c}/sandboxes.json")));
        if let Some(checkout) = &self.checkout {
            add(Some(format!("{checkout}/flows")));
            add(Some(checkout.clone()));
        }
        found
    }

    /// `credential_cause(path, directory, locations)`: the NAME CLASS that makes `path` a file iris will never upload, or `None`. Judges a string; reads nothing. A value that is not a usable
    /// path string is denied (a class, not an exception), so a caller cannot pass `None` to skip the list. `locations` are iris's own paths (`iris_locations()` when `None`): anything at or
    /// under one is denied. The shared write-door list is consulted first (`Door::sensitive`) and the credential classes of this module after it. Every component is folded first (`fold`),
    /// so a look-alike, a zero-width character or a trailing dot does not beat a name.
    #[must_use]
    pub fn credential_cause(&self, path: &str, directory: bool, locations: Option<&[String]>) -> Option<String> {
        if path.is_empty() || path.contains('\0') {
            return Some("an unreadable path".to_string());
        }
        let door = self.door();
        if let Some(shared) = door.sensitive(path, directory) {
            return Some(format!("a startup, key or system location ({shared})"));
        }
        let parts: Vec<String> = path.split('/').map(fold).filter(|f| !f.is_empty()).collect();
        if parts.is_empty() {
            return Some("the filesystem root".to_string());
        }
        let folded_path = format!("/{}", parts.join("/"));
        if folded_path != path {
            if let Some(shared) = door.sensitive(&folded_path, directory) {
                return Some(format!("a startup, key or system location ({shared})"));
            }
        }
        if let Some(named) = class_of(&parts) {
            return Some(named.to_string());
        }
        let owned;
        let where_: &[String] = match locations {
            Some(l) => l,
            None => {
                owned = self.iris_locations();
                &owned
            }
        };
        let candidate = normpath(path);
        for own in where_ {
            let own = normpath(own);
            if !own.is_empty() && inside(&candidate, &own) {
                return Some("iris's own state".to_string());
            }
        }
        // the last component is judged here, folded as every other name is (a full-width tilde is a tilde); the directories on the way are the shared list's (`Door::sensitive`)
        if parts.last().is_some_and(|last| short_name_shaped(last)) {
            return Some(SHORT_NAME_CAUSE.to_string());
        }
        None
    }

    /// `_all_homes()`: every home directory on this box a root must not be, contain or be the parent of: this user's (every spelling `Door::homes` knows) and the other accounts' (`/home/*`,
    /// `/root`, `/Users/*`, and on WSL the Windows profiles `/mnt/<drive>/Users/*`, which are homes whose secrets are not dot-named), realpath'd.
    fn all_homes(&self) -> Vec<String> {
        let mut found: Vec<String> = Vec::new();
        let mut add = |path: &str| {
            if is_abs(path) && Path::new(path).is_dir() {
                let real = real_or(path);
                if real != "/" && !found.contains(&real) {
                    found.push(real);
                }
            }
        };
        for home in self.door().homes() {
            add(&home);
        }
        for hit in glob_star("/home") {
            add(&hit);
        }
        for hit in glob_star("/Users") {
            add(&hit);
        }
        for drive in glob_star("/mnt") {
            for hit in glob_star(&format!("{drive}/Users")) {
                add(&hit);
            }
        }
        add("/root");
        if let Ok(passwd) = fs::read_to_string("/etc/passwd") {
            let me = getuid();
            for line in passwd.lines() {
                let f: Vec<&str> = line.split(':').collect();
                if f.len() >= 6 && f[2].parse::<u32>().is_ok_and(|uid| uid >= 1000 || uid == me) {
                    add(f[5]);
                }
            }
        }
        found
    }

    /// `check_root(raw, locations, homes, mounts)`: the realpath of a directory the session may upload from, else the reason it may not be. The root is the human's choice, so it is judged hard:
    /// absolute (a relative one would resolve against whichever cwd the server started in), an existing directory, free of `..`, and then by its realpath. The refusal names the RULE and
    /// never the path it was given. `homes` and `mounts` are for the tests.
    ///
    /// # Errors
    /// The sentence that refuses.
    pub fn check_root(&self, raw: &str, locations: Option<&[String]>, homes: Option<&[String]>, mounts: Option<&[String]>) -> Result<String, String> {
        if raw.is_empty() {
            return Err("the upload root must be a non-empty string naming a directory".to_string());
        }
        if raw.chars().count() > PATH_LIMIT || control(raw) || !utf8(raw) {
            return Err("the upload root is not a usable path (a control character, a non-UTF-8 byte or too long)".to_string());
        }
        if !is_abs(raw) {
            return Err("the upload root must be an ABSOLUTE path: a relative one would resolve against whatever directory the server happened to start in".to_string());
        }
        if raw.split('/').any(|c| c == "..") {
            return Err("the upload root may not contain a '..' component".to_string());
        }
        let owned;
        let where_: &[String] = match locations {
            Some(l) => l,
            None => {
                owned = self.iris_locations();
                &owned
            }
        };
        let Some(real) = realpath_strict(raw) else { return Err("the upload root does not exist (or cannot be resolved)".to_string()) };
        if !Path::new(&real).is_dir() {
            return Err("the upload root must be a directory".to_string());
        }
        if real == "/" {
            return Err("the upload root may not be the filesystem root".to_string());
        }
        if real.split('/').filter(|p| !p.is_empty()).count() < MIN_ROOT_DEPTH {
            return Err(format!("the upload root is too broad: name a directory at least {MIN_ROOT_DEPTH} levels deep that only you write into, such as ~/Pictures/uploads"));
        }
        if SHARED_TEMP.iter().any(|t| real_or(t) == real) {
            return Err("the upload root may not be a shared temp directory (everything on the box writes there): name a subdirectory only you write into".to_string());
        }
        let mount_list: Vec<String> = mounts.map_or_else(mount_points, <[String]>::to_vec);
        if ismount(&real) || mount_list.iter().any(|m| real_or(m) == real) {
            return Err("the upload root may not be a filesystem mount point (it is a whole volume, not a folder)".to_string());
        }
        if mount_list.iter().any(|m| !m.is_empty() && real_or(m) != real && inside(&real_or(m), &real)) {
            return Err("the upload root may not contain another filesystem mount (it would carry that volume in)".to_string());
        }
        let home_list: Vec<String> = match homes {
            Some(h) => h.iter().map(|x| real_or(x)).collect(),
            None => self.all_homes(),
        };
        for home_real in &home_list {
            if real == *home_real || inside(home_real, &real) {
                return Err("the upload root may not be a home directory or contain one: it would reach ~/.ssh, ~/.aws and every other secret in it. Name a subdirectory such as ~/Pictures".to_string());
            }
        }
        if real.split('/').any(|p| pystr::casefold(p) == "appdata") {
            return Err("the upload root may not be inside a Windows AppData directory (credential stores live there)".to_string());
        }
        for form in [raw, real.as_str()] {
            if let Some(cause) = self.credential_cause(form, true, Some(where_)) {
                return Err(format!("the upload root is {cause}, which iris never uploads from"));
            }
        }
        for own in where_ {
            let own_real = real_or(own);
            if inside(&own_real, &real) {
                return Err("the upload root would contain iris's own state, which iris never uploads".to_string());
            }
        }
        Ok(real)
    }

    /// `human_roots(environ)`: `(roots, notes)`, the roots the human listed in `IRIS_UPLOAD_ROOTS`, each realpath'd and judged by `check_root`. An entry that fails is DROPPED and named (never
    /// honoured); `notes` goes to the server's stderr where only the human reads it. Nothing set is nothing allowed.
    #[must_use]
    pub fn human_roots(&self, environ: &dyn Env) -> (Vec<String>, Vec<String>) {
        let mut roots: Vec<String> = Vec::new();
        let mut notes: Vec<String> = Vec::new();
        for entry in environ.get(ROOTS_ENV).unwrap_or_default().split(':') {
            if entry.is_empty() {
                continue;
            }
            match self.check_root(entry, None, None, None) {
                Err(why) => notes.push(format!("{ROOTS_ENV}: {} ignored ({why})", pr(entry, 80))),
                Ok(real) => {
                    if !roots.contains(&real) {
                        roots.push(real);
                    }
                }
            }
        }
        (roots, notes)
    }

    /// `check_path(raw, root_real, max_bytes, locations)`: `Ok(Checked)` for a file that may be uploaded, else the refusal (data: `state`, `cause`, `reason`, and for a credential a `class`).
    /// Dispatches nothing. A relative path is joined to the root. Whatever is not provably a regular file inside the root is the one cause `not-in-root`.
    ///
    /// # Errors
    /// The refusal.
    pub fn check_path(&self, raw: &Value, root_real: &str, max_bytes: i64, locations: Option<&[String]>) -> Result<Checked, Value> {
        self.check_path_between(raw, root_real, max_bytes, locations, &mut || {})
    }

    /// [`Judge::check_path`] with a seam: `between` runs after the realpath and the deny list have judged the path and before the file is looked at, the window a swap of a parent
    /// directory has to win. A test models the race with it deterministically; production passes a closure that does nothing.
    ///
    /// # Errors
    /// The refusal.
    pub fn check_path_between(&self, raw: &Value, root_real: &str, max_bytes: i64, locations: Option<&[String]>, between: &mut dyn FnMut()) -> Result<Checked, Value> {
        if let Some(why) = shape(raw) {
            return Err(refusal(BAD_PATH, "bad-path", &format!("refused: {why}. Nothing was sent to the page."), vec![]));
        }
        let raw = raw.as_str().unwrap_or("");
        let joined = if is_abs(raw) { raw.to_string() } else { pjoin(root_real, raw) };
        let owned;
        let where_: &[String] = match locations {
            Some(l) => l,
            None => {
                owned = self.iris_locations();
                &owned
            }
        };
        if let Some(cause) = self.credential_cause(&joined, false, Some(where_)) {
            return Err(credential(&cause, raw));
        }
        let Some(real) = realpath_strict(&joined) else { return Err(not_in_root(raw)) };
        if !inside(&real, root_real) || real == root_real {
            return Err(not_in_root(raw));
        }
        if let Some(cause) = self.credential_cause(&real, false, Some(where_)) {
            return Err(credential(&cause, raw));
        }
        between();
        // looked at THROUGH THE DIRECTORIES, never by the string again: a parent swapped for a link after the realpath is an error here, so the dev and inode recorded are those of a file
        // that stands in the root as it was judged (audit 2026-12-07, finding 2; the frozen Python's `os.lstat(real)` follows it)
        let Ok(st) = lstat_walked(&real) else { return Err(not_in_root(raw)) };
        if let Some(bad) = stat_refusal(st.mode, st.nlink, st.size, max_bytes, &leaf(raw)) {
            return Err(bad);
        }
        Ok(Checked { base: basename(&real).to_string(), size: st.size, dev: st.dev, ino: st.ino, real })
    }

    /// `check_paths(raws, root_real, max_bytes, locations)`: the whole list or nothing, judged in order, first failure wins. The count is checked before any path is touched. The refusal of a bad
    /// entry carries its 1-based `index`.
    ///
    /// # Errors
    /// The refusal.
    pub fn check_paths(&self, raws: Option<&Value>, root_real: &str, max_bytes: i64, locations: Option<&[String]>) -> Result<Vec<Checked>, Value> {
        let stays = realpath(root_real).is_ok_and(|r| r == root_real) && Path::new(root_real).is_dir();
        if !stays {
            return Err(refusal(
                BAD_PATH,
                "changed",
                "the upload root is no longer the directory this session was opened with (it was moved, removed or replaced by a link). Nothing was sent to the page; open a new session",
                vec![],
            ));
        }
        let list = match raws {
            Some(Value::List(l)) if !l.is_empty() => l,
            _ => {
                return Err(refusal(
                    BAD_PATH,
                    "none-given",
                    "upload needs a list of one or more paths and got none. (There is no way to clear an input: Chrome ignores an empty list.)",
                    vec![],
                ))
            }
        };
        if list.len() > MAX_FILES {
            return Err(refusal(BAD_PATH, "too-many", &format!("{} paths is over the limit of {MAX_FILES} per upload. Nothing was sent to the page", list.len()), vec![]));
        }
        let mut out = Vec::new();
        for (index, raw) in list.iter().enumerate() {
            match self.check_path(raw, root_real, max_bytes, locations) {
                Ok(c) => out.push(c),
                Err(mut why) => {
                    why.insert("index", Value::Int(i64::try_from(index + 1).unwrap_or(i64::MAX)));
                    return Err(why);
                }
            }
        }
        Ok(out)
    }

    /// `_stage_root(artifact_dir)`: `<artifact_dir>/uploads`, a real 0700 directory this user owns; else why not.
    fn stage_root(&self, artifact_dir: &str) -> Result<String, String> {
        let door = self.door();
        if let Some(why) = crate::downloads_fs::owned_session_dir(&door, artifact_dir) {
            return Err(format!("iris has no private directory to stage the copy in ({})", pr(&why, 120)));
        }
        let target = pjoin(artifact_dir, STAGE_DIRNAME);
        let made = || -> io::Result<Result<(), String>> {
            match fs::DirBuilder::new().mode(0o700).create(&target) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
            let st = fs::symlink_metadata(&target)?;
            if st.file_type().is_symlink() || !st.is_dir() || st.uid() != door.euid() {
                return Ok(Err("the staging directory is not a plain directory this user owns".to_string()));
            }
            if st.mode() & 0o077 != 0 {
                fs::set_permissions(&target, fs::Permissions::from_mode(0o700))?;
            }
            if real_or(&target) != pjoin(&real_or(artifact_dir), STAGE_DIRNAME) {
                return Ok(Err("the staging directory resolves outside the session's artifact directory".to_string()));
            }
            Ok(Ok(()))
        };
        match made() {
            Ok(Ok(())) => Ok(target),
            Ok(Err(why)) => Err(why),
            Err(e) => Err(format!("the staging directory could not be made ({})", os_name(&e))),
        }
    }

    /// `stage(checked, fds, artifact_dir, node, max_bytes)`: private copies of the files `files` hold, one directory each. `files` are the descriptors [`verify_open`] returned (the source is
    /// read from them, never re-opened by path). The copies live in `<artifact_dir>/uploads/n<node>-XXXXXXXX/<index>/<name>`; an earlier copy for the SAME input node goes once the new one
    /// is complete. Nothing is left behind on a refusal.
    ///
    /// # Errors
    /// The refusal.
    pub fn stage(&self, checked: &[Checked], files: &[File], artifact_dir: &str, node: i64, max_bytes: i64) -> Result<Vec<Staged>, Value> {
        let root = self.stage_root(artifact_dir).map_err(|why| staging_refusal("staging", &why))?;
        let prefix = format!("n{node}-");
        let mut have: i64 = 0;
        if let Ok(rd) = fs::read_dir(&root) {
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if !name.starts_with(&prefix) {
                    have = have.saturating_add(tree_bytes(&entry.path()));
                }
            }
        }
        let want: i64 = checked.iter().map(|c| c.size).sum();
        if have.saturating_add(want) > STAGE_TOTAL_BYTES {
            return Err(staging_refusal(
                "stage-full",
                &format!("this session already holds {} MiB of staged copies (the limit is {} MiB); close the session to release them", have / MIB, STAGE_TOTAL_BYTES / MIB),
            ));
        }
        let made = mkdtemp(&root, &prefix).map_err(|e| staging_refusal("staging", &format!("the staging directory could not be made ({})", os_name(&e))))?;
        let undo = |made: &str| {
            let _ = fs::remove_dir_all(made);
        };
        let mut out: Vec<Staged> = Vec::new();
        for (index, (item, file)) in checked.iter().zip(files).enumerate() {
            let where_ = pjoin(&made, &(index + 1).to_string());
            let step = (|| -> Result<Staged, Result<Value, io::Error>> {
                fs::DirBuilder::new().mode(0o700).create(&where_).map_err(Err)?;
                let name = stage_name(&item.base);
                let path = pjoin(&where_, &name);
                match copy_one(file, &path, max_bytes).map_err(Err)? {
                    Copied::TooBig => Err(Ok(refusal(
                        BAD_PATH,
                        "too-large",
                        &format!("{} grew past this session's cap of {max_bytes} bytes while it was copied. Nothing was sent to the page", pr(&item.base, 60)),
                        vec![],
                    ))),
                    Copied::Torn => Err(Ok(refusal(
                        BAD_PATH,
                        "changed",
                        &format!("{} changed while iris copied it (its size or time moved). Nothing was sent to the page", pr(&item.base, 60)),
                        vec![],
                    ))),
                    Copied::Done(size, sha256) => {
                        if size != item.size {
                            return Err(Ok(refusal(
                                BAD_PATH,
                                "changed",
                                &format!("{} changed while iris copied it (its size or time moved). Nothing was sent to the page", pr(&item.base, 60)),
                                vec![],
                            )));
                        }
                        Ok(Staged { name, path, size, sha256 })
                    }
                }
            })();
            match step {
                Ok(staged) => out.push(staged),
                Err(Ok(stop)) => {
                    undo(&made);
                    return Err(stop);
                }
                Err(Err(e)) => {
                    undo(&made);
                    return Err(staging_refusal("staging", &format!("a private copy could not be written ({})", os_name(&e))));
                }
            }
        }
        if let Ok(rd) = fs::read_dir(&root) {
            let made_name = basename(&made).to_string();
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with(&prefix) && name != made_name {
                    let _ = fs::remove_dir_all(entry.path());
                }
            }
        }
        Ok(out)
    }
}

/// `_shape(raw)`: why `raw` is not a path string iris will judge, or `None`. No filesystem access.
fn shape(raw: &Value) -> Option<String> {
    let Value::Str(raw) = raw else { return Some("a path must be a non-empty string".to_string()) };
    if raw.is_empty() {
        return Some("a path must be a non-empty string".to_string());
    }
    if raw.chars().count() > PATH_LIMIT {
        return Some(format!("a path longer than {PATH_LIMIT} characters"));
    }
    if control(raw) {
        return Some("a path with a control character (NUL, a newline, an escape)".to_string());
    }
    if !utf8(raw) {
        return Some("a path that is not valid UTF-8 (Chrome names a file in UTF-8)".to_string());
    }
    if raw.split('/').any(|c| c == "..") {
        return Some("a path with a '..' component (refused even when it lands inside the root)".to_string());
    }
    None
}

/// `_leaf(raw)`: a short, escaped label for a refusal: the last component only, never the directories above it.
fn leaf(raw: &str) -> String {
    pr(basename(raw.trim_end_matches('/')), 60)
}

/// `_not_in_root(raw)`: the ONE message for a path that is not provably a regular file inside the root as the caller can see it: it does not exist, or it resolves outside the root, or it is an
/// unreadable link. The two are never told apart (answering "missing" versus "outside-root" answered whether a path EXISTS anywhere on the box).
fn not_in_root(raw: &str) -> Value {
    refusal(
        BAD_PATH,
        "not-in-root",
        &format!("{} is not a file inside the upload root this session was opened with (it does not exist there, or it resolves elsewhere). Nothing was sent to the page", leaf(raw)),
        vec![],
    )
}

fn credential(cause: &str, raw: &str) -> Value {
    refusal(
        CREDENTIAL,
        "credential",
        &format!("{} is {cause}, which iris never uploads (judged by its name and location, never by reading it). Nothing was sent to the page", leaf(raw)),
        vec![("class", s(cause))],
    )
}

fn size_of(st: &fs::Metadata) -> i64 {
    i64::try_from(st.size()).unwrap_or(i64::MAX)
}

/// `_stat_refusal(st, max_bytes, leaf)`: the refusal for a stat result that is not an uploadable file, or `None`. Over the three fields it reads, so a device node (which an unprivileged
/// test cannot make) is held by its mode bits alone.
#[must_use]
pub fn stat_refusal(mode: u32, nlink: u64, size: i64, max_bytes: i64, leaf: &str) -> Option<Value> {
    if mode & 0o170_000 != 0o100_000 {
        return Some(refusal(BAD_PATH, "not-regular", &format!("{leaf} is not a regular file (a directory, device, pipe or socket). Nothing was sent to the page"), vec![]));
    }
    if nlink != 1 {
        return Some(refusal(
            BAD_PATH,
            "hard-link",
            &format!(
                "{leaf} has {nlink} names on this filesystem, so iris cannot tell that it is the file the root was meant to hold (a hard link inside the root to a file outside it passes every path check). Nothing was sent to the page"
            ),
            vec![],
        ));
    }
    if size > max_bytes {
        return Some(refusal(BAD_PATH, "too-large", &format!("{leaf} is {size} bytes, over this session's cap of {max_bytes}. Nothing was sent to the page"), vec![]));
    }
    None
}

/// `root_allowed(raw, roots)`: is `raw` (a root an MCP caller named) equal to, or inside, one of the human's `roots`? Judged on the realpath of what was named, so a link to elsewhere is
/// elsewhere. A relative or malformed value is not.
#[must_use]
pub fn root_allowed(raw: &str, roots: &[String]) -> bool {
    if raw.is_empty() || !is_abs(raw) || raw.contains('\0') {
        return false;
    }
    let Ok(real) = realpath(raw) else { return false };
    roots.iter().any(|root| inside(&real, root))
}

/// `not_allowed_reason()`.
#[must_use]
pub fn not_allowed_reason() -> String {
    format!(
        "this server only honours an upload root that the human listed in {ROOTS_ENV} in the environment of the MCP server (a directory equal to, or containing, the one you named); nothing was opened. A person at a shell can open a session with `iris session open --allow-uploads DIR`"
    )
}

/// `verify_open(checked, max_bytes)`: the last look before the dispatch. Each file is opened `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` THROUGH ITS DIRECTORIES, one `openat` at a time from `/`
/// ([`walk_to_parent`]: a link in ANY component is an error, where the frozen Python's `os.open(path)` follows every parent; a FIFO swapped in cannot block the open), `fstat`ed, and refused unless it is the SAME device and inode that `check_path` saw, still regular, still one link and still within the cap, and its path still
/// resolves to itself (a parent directory swapped for a link moves the realpath). No descriptor outlives a failure.
///
/// # Errors
/// The refusal.
pub fn verify_open(checked: &[Checked], max_bytes: i64) -> Result<Vec<File>, Value> {
    verify_open_between(checked, max_bytes, &mut |_| {})
}

/// The two windows of [`verify_open_between`] a test can act in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Window {
    /// After the judgement, before the file is opened.
    BeforeOpen,
    /// After the file is open, before the descriptor is judged.
    AfterOpen,
}

/// [`verify_open`] with a seam, the way [`Judge::check_path_between`] has one: `between` runs in each [`Window`] of each file. Production passes a closure that does nothing.
///
/// # Errors
/// The refusal.
pub fn verify_open_between(checked: &[Checked], max_bytes: i64, between: &mut dyn FnMut(Window)) -> Result<Vec<File>, Value> {
    let mut files: Vec<File> = Vec::new();
    for item in checked {
        between(Window::BeforeOpen);
        let Ok(file) = open_walked(&item.real) else {
            return Err(refusal(
                BAD_PATH,
                "changed",
                &format!("{} changed between the check and the open (it could not be opened without following a link). Nothing was sent to the page", pr(&item.base, 60)),
                vec![],
            ));
        };
        between(Window::AfterOpen);
        // the DESCRIPTOR's own name is judged too: `/proc/self/fd` keeps the name the kernel was asked for, so an NTFS alias stays an alias there (audit 2026-12-07, finding 1)
        let by_fd = fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).ok().and_then(|p| p.to_str().map(str::to_string));
        if [by_fd.as_deref().unwrap_or(&item.real), item.real.as_str()].iter().any(|name| short_name_shaped(&fold(basename(name)))) {
            return Err(credential(SHORT_NAME_CAUSE, &item.base));
        }
        let Ok(st) = file.metadata() else {
            return Err(refusal(
                BAD_PATH,
                "changed",
                &format!("{} changed between the check and the open (it could not be opened without following a link). Nothing was sent to the page", pr(&item.base, 60)),
                vec![],
            ));
        };
        let same = st.dev() == item.dev && st.ino() == item.ino && st.mode() & 0o170_000 == 0o100_000 && realpath(&item.real).is_ok_and(|r| r == item.real);
        if !same {
            return Err(refusal(
                BAD_PATH,
                "changed",
                &format!("{} is not the file that was checked (another file, a link or a swapped directory took its place). Nothing was sent to the page", pr(&item.base, 60)),
                vec![],
            ));
        }
        if let Some(bad) = stat_refusal(st.mode(), st.nlink(), size_of(&st), max_bytes, &pr(&item.base, 60)) {
            return Err(bad);
        }
        files.push(file);
    }
    Ok(files)
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
// the private copy
// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

/// `_stage_name(base)`: the name the page will see: `base` with every control, format-less surrogate and path separator replaced by `_`, at most 255 bytes, never empty, `.` or `..`.
#[must_use]
pub fn stage_name(base: &str) -> String {
    let replaced: String = base
        .chars()
        .map(|ch| {
            let code = ch as u32;
            if code < 0x20 || (0x7F..=0x9F).contains(&code) || ch == '/' || ch == '\\' { '_' } else { ch }
        })
        .collect();
    let mut name: String = replaced.trim_matches(pystr::is_space).to_string();
    while name.len() > 255 {
        name.pop();
    }
    if name.is_empty() || name == "." || name == ".." { "upload".to_string() } else { name }
}

fn staging_refusal(cause: &str, reason: &str) -> Value {
    refusal(if cause == "staging" { DISPATCH_FAILED } else { BAD_PATH }, cause, &format!("{reason}. Nothing was sent to the page"), vec![])
}

/// `_tree_bytes(path)`: the sizes of every file under `path` (`os.walk`, `lstat`; a link to a directory is not followed or counted).
fn tree_bytes(path: &Path) -> i64 {
    let mut total: i64 = 0;
    let Ok(rd) = fs::read_dir(path) else { return 0 };
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(lst) = fs::symlink_metadata(&p) else { continue };
        let is_dir_following = fs::metadata(&p).is_ok_and(|m| m.is_dir());
        if is_dir_following {
            if !lst.file_type().is_symlink() {
                total = total.saturating_add(tree_bytes(&p));
            }
        } else {
            total = total.saturating_add(size_of(&lst));
        }
    }
    total
}

/// `tempfile.mkdtemp(prefix=, dir=)`: a new 0700 directory named `<prefix><8 characters>`.
fn mkdtemp(dir: &str, prefix: &str) -> io::Result<String> {
    use ring::rand::{SecureRandom, SystemRandom};
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789_";
    for _ in 0..100 {
        let mut raw = [0_u8; 8];
        SystemRandom::new().fill(&mut raw).map_err(|_| io::Error::other("no random source"))?;
        let name: String = raw.iter().map(|b| ALPHABET[usize::from(*b) % ALPHABET.len()] as char).collect();
        let path = pjoin(dir, &format!("{prefix}{name}"));
        match fs::DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => return Ok(path),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::from(io::ErrorKind::AlreadyExists))
}

/// What `_copy_one` found.
enum Copied {
    Done(i64, String),
    /// The source held more than the limit.
    TooBig,
    /// The source moved while it was read: its size, mtime, ctime or link count changed, or fewer bytes were read than it holds.
    Torn,
}

/// `_copy_one(fd, dest, limit)`: copy at most `limit + 1` bytes of the descriptor into the new file `dest` (0600, `O_EXCL`, never a link). The descriptor is `fstat`ed before and after: a source
/// whose size, mtime or link count moved while it was read is torn (a torn copy is never used).
fn copy_one(src: &File, dest: &str, limit: i64) -> io::Result<Copied> {
    copy_one_between(src, dest, limit, &mut || {})
}

/// [`copy_one`] with a seam: `between` runs after the last byte is read and before the second `fstat`, which is where a file that moves under the copy is seen. Production passes nothing; a unit
/// test moves the source there, because no test can time a write against a copy deterministically.
fn copy_one_between(src: &File, dest: &str, limit: i64, between: &mut dyn FnMut()) -> io::Result<Copied> {
    let before = src.metadata()?;
    let mut out = OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(dest)?;
    let mut hasher = digest::Context::new(&digest::SHA256);
    let mut total: i64 = 0;
    let mut buf = vec![0_u8; usize::try_from(MIB).unwrap_or(1 << 20)];
    let mut reader = src;
    loop {
        let want = usize::try_from((MIB).min(limit + 1 - total)).unwrap_or(1);
        let n = reader.read(&mut buf[..want])?;
        if n == 0 {
            break;
        }
        total += i64::try_from(n).unwrap_or(i64::MAX);
        if total > limit {
            return Ok(Copied::TooBig);
        }
        hasher.update(&buf[..n]);
        out.write_all(&buf[..n])?;
    }
    out.sync_all()?;
    drop(out);
    between();
    let after = src.metadata()?;
    let key = |m: &fs::Metadata| (m.size(), m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec(), m.nlink());
    if key(&before) != key(&after) || i64::try_from(after.size()).unwrap_or(-1) != total {
        return Ok(Copied::Torn);
    }
    let hex: String = hasher.finish().as_ref().iter().map(|b| format!("{b:02x}")).collect();
    Ok(Copied::Done(total, hex))
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
// the verb
// ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

/// `_block(**fields)`: the `upload` block every result of the verb carries, every key on every path.
#[must_use]
pub fn block(fields: Vec<(&str, Value)>) -> Value {
    let mut out = Value::Dict(
        [
            ("files", Value::Null),
            ("count", Value::Null),
            ("multiple", Value::Null),
            ("cause", Value::Null),
            ("class", Value::Null),
            ("index", Value::Null),
            ("origin", Value::Null),
            ("isolation", Value::Null),
            ("page_can_read", Value::Bool(false)),
            ("staged", Value::Null),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect(),
    );
    for (k, v) in fields {
        out.insert(k, v);
    }
    out
}

/// `_result(state, reason, ref, **fields)`.
fn result(state: &str, reason: &str, ref_: Option<Value>, fields: Vec<(&str, Value)>) -> Value {
    step_result(state, Some("upload"), reason, vec![("ref", ref_.unwrap_or(Value::Null)), ("upload", block(fields))])
}

/// `off_result()`: the answer of a session opened without `--allow-uploads`: nothing was looked at, nothing was sent.
#[must_use]
pub fn off_result() -> Value {
    result(
        OFF,
        "this session was not opened with uploads on, so the upload verb is off and nothing was sent to the page (open the session with --allow-uploads DIR, or allow_uploads: DIR over MCP: the directory is the only place a file can come from)",
        None,
        vec![("cause", Value::Null)],
    )
}

/// The answer of `cli.cmd_upload` for a session this process does not hold: `refused:not-live-here` for one the registry records, `no-such-session` for one nobody recorded, each with the empty
/// `upload` block. `session` is the name as the caller typed it (`%r`).
#[must_use]
pub fn not_live_result(session: &str, recorded: bool) -> Value {
    let (state, reason) = if recorded {
        (
            "refused:not-live-here",
            format!("session {} is recorded but was opened by another process, and a session cannot be driven from outside the process holding its CDP pipe", pystr::str_repr(session)),
        )
    } else {
        ("no-such-session", format!("iris has no record of a session {}", pystr::str_repr(session)))
    };
    step_result(state, Some("upload"), &reason, vec![("upload", block(vec![]))])
}

fn from_refusal(why: &Value, ref_: Option<Value>) -> Value {
    result(
        why.get("state").and_then(Value::as_str).unwrap_or(""),
        why.get("reason").and_then(Value::as_str).unwrap_or(""),
        ref_,
        vec![
            ("cause", why.get("cause").cloned().unwrap_or(Value::Null)),
            ("index", why.get("index").cloned().unwrap_or(Value::Null)),
            ("class", why.get("class").cloned().unwrap_or(Value::Null)),
        ],
    )
}

fn target(cause: &str, reason: &str, ref_: Option<Value>) -> Value {
    result(BAD_TARGET, reason, ref_, vec![("cause", s(cause))])
}

/// `_origin(b)`: `scheme://host[:port]` of the page the file was handed to, or `None`. No path, query or user information.
fn origin(d: &mut dyn Drive) -> Option<String> {
    let href = crate::wait::current_url(d, 2.0)?;
    let parts = crate::pyurl::urlparse(&href).ok()?;
    let host = parts.hostname()?;
    if parts.scheme.is_empty() {
        return None;
    }
    let host = if host.contains(':') { format!("[{host}]") } else { host };
    let port = parts.port().ok()?;
    Some(pr(&format!("{}://{host}{}", parts.scheme.to_ascii_lowercase(), port.filter(|p| *p != 0).map_or_else(String::new, |p| format!(":{p}"))), text::URL_LIMIT))
}

/// `_names(got)`: `a.txt (13 bytes), b.csv (8 bytes)` for `(name, size)` pairs as the input reported them, each name escaped.
fn names(got: &[(String, Value)]) -> String {
    let shown: Vec<String> = got.iter().take(MAX_FILES).map(|(n, sz)| format!("{} ({} bytes)", pr(n, text::FILE_LIMIT), size_text(sz))).collect();
    if shown.is_empty() { "no files".to_string() } else { shown.join(", ") }
}

/// `%d` of a size the page reported.
fn size_text(v: &Value) -> String {
    match v {
        Value::Int(i) => i.to_string(),
        Value::Float(f) => format!("{}", *f as i64),
        other => iris_script::pyrepr::str_of(other),
    }
}

/// `_where(origin, isolation)`.
fn where_(origin: Option<&str>, isolation: Option<&str>) -> String {
    format!("the page is {}{}", origin.unwrap_or("of an origin iris could not read"), isolation.filter(|i| !i.is_empty()).map_or_else(String::new, |i| format!(", isolation {i}")))
}

/// Python `int(value)` of a JSON number or numeric string, `None` where it would raise `TypeError` or `ValueError`.
fn py_int(v: &Value) -> Option<i64> {
    match v {
        Value::Int(i) => Some(*i),
        Value::Bool(b) => Some(i64::from(*b)),
        Value::Float(f) if f.is_finite() => Some(*f as i64),
        Value::Str(t) => t.trim().parse::<i64>().ok(),
        _ => None,
    }
}

/// `a == b` for a size the page reported against the size of the copy.
fn same_size(reported: &Value, want: i64) -> bool {
    match reported {
        Value::Int(i) => *i == want,
        Value::Float(f) => (*f - want as f64).abs() == 0.0,
        Value::Bool(b) => i64::from(*b) == want,
        _ => false,
    }
}

impl Judge<'_> {
    /// `upload(b, refs, token, raws, root_real, max_bytes, isolation, locations, timeout, stage_dir)`: put the files into the `<input type=file>` behind `token`. Every outcome is a named state.
    ///
    /// The paths are judged FIRST and on their own ([`Judge::check_paths`]): a refusal there has not looked at the page, let alone sent it anything. Then, as `act` does, the step runs inside
    /// the dialog, popup and download collectors, because a change handler can open a window, start a download or raise a confirm. `stage_dir` is the session's artifact directory, where the
    /// private copy is made.
    ///
    /// # Errors
    /// `Raise::Interrupt` and the raises the Python's `upload` does not catch.
    #[allow(clippy::too_many_arguments)]
    pub fn upload(
        &self,
        d: &mut dyn Drive,
        refs: &RefTable,
        token: &str,
        raws: Option<&Value>,
        root_real: &str,
        max_bytes: i64,
        isolation: Option<&str>,
        locations: Option<&[String]>,
        timeout: f64,
        stage_dir: &str,
        hooks: &mut dyn StepHooks,
    ) -> R<Value> {
        let checked = match self.check_paths(raws, root_real, max_bytes, locations) {
            Ok(c) => c,
            Err(why) => return Ok(from_refusal(&why, None)),
        };
        if let Some(held) = d.pending_dialog() {
            return Ok(refused_dialog_open("upload", &held, vec![("upload", block(vec![]))]));
        }
        let dmark = d.dialog_mark();
        let mark = hooks.begin(d);
        let res = match self.drive(d, refs, token, &checked, max_bytes, isolation, timeout, stage_dir) {
            Ok(r) => r,
            Err(e) => {
                hooks.abort(d);
                return Err(e);
            }
        };
        let res = hooks.finish(d, mark, res);
        let folded = dialog_step(&res, d, dmark);
        Ok(scrub_typed(d, &folded, &[]))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn drive(&self, d: &mut dyn Drive, refs: &RefTable, token: &str, checked: &[Checked], max_bytes: i64, isolation: Option<&str>, timeout: f64, stage_dir: &str) -> R<Value> {
        if refs.lookup(token).1.is_some_and(|m| m.pixel.as_ref().is_some_and(truthy)) {
            return Ok(target(
                "pixel",
                &format!("ref {} names a point, not an element, so there is no file input to upload into", pr(token, 40)),
                None,
            ));
        }
        let stale = match d.real() {
            Some((b, page)) => observe::resolve(b, page, refs, token, timeout),
            None => pydict! {"state" => vs("resolve-failed"), "reason" => vs("no browser to read the ref in"), "ref" => Value::Null},
        };
        if stale.get("state").and_then(Value::as_str) != Some("current") {
            return Ok(step_result(
                "unverified:stale-ref",
                Some("upload"),
                stale.get("reason").and_then(Value::as_str).unwrap_or(""),
                vec![("ref", stale.get("ref").cloned().unwrap_or(Value::Null)), ("upload", block(vec![]))],
            ));
        }
        let ref_ = stale.get("ref").cloned().unwrap_or(Value::Null);
        let label = describe_ref(&ref_);
        if ref_.get("frame").is_some_and(truthy) {
            return Ok(target(
                "frame",
                &format!("{label} is inside a frame, and iris reads a frame's input in that frame's own world, which this verb does not do yet. Nothing was sent"),
                Some(ref_),
            ));
        }
        if ref_.get("offtree").is_some_and(truthy) {
            return Ok(target("offtree", &format!("{label} was addressed off the tree and is not a listed file input. Nothing was sent"), Some(ref_)));
        }
        let Some(Value::Int(bid)) = ref_.get("backend_node_id").cloned() else {
            return Err(Raise::Other { class: "KeyError", message: "'backend_node_id'".to_string() });
        };
        let facts = match on_element(d, bid, FACTS_JS, timeout, None, false) {
            Ok(f) => f,
            Err(e) if e.is_browser_error() => {
                return Ok(target("unreadable", &format!("iris could not read {label} ({}), so it will not hand it a file", pr(&e.message(), 200)), Some(ref_)));
            }
            Err(e) => return Err(e),
        };
        if !matches!(facts, Value::Dict(_)) || facts.get("file") != Some(&Value::Bool(true)) {
            return Ok(target("not-file-input", &format!("{label} is not an <input type=file>. Nothing was sent"), Some(ref_)));
        }
        if facts.get("disabled") == Some(&Value::Bool(true)) {
            return Ok(target("disabled", &format!("{label} is disabled, so the page would ignore a file put in it. Nothing was sent"), Some(ref_)));
        }
        if facts.get("directory") == Some(&Value::Bool(true)) {
            return Ok(target(
                "directory-input",
                &format!("{label} is a directory picker (webkitdirectory): Chrome takes no single file in one (measured: it holds nothing afterwards), so iris sends nothing"),
                Some(ref_),
            ));
        }
        let multiple = facts.get("multiple") == Some(&Value::Bool(true));
        if checked.len() > 1 && !multiple {
            return Ok(result(
                BAD_PATH,
                &format!(
                    "{label} takes ONE file (it is not `multiple`) and {} paths were given: Chrome would keep only the first, silently, so iris refuses instead. Nothing was sent",
                    checked.len()
                ),
                Some(ref_),
                vec![("cause", s("multiple")), ("multiple", Value::Bool(false))],
            ));
        }
        let files = match verify_open(checked, max_bytes) {
            Ok(f) => f,
            Err(why) => return Ok(from_refusal(&why, Some(ref_))),
        };
        let staged = self.stage(checked, &files, stage_dir, bid, max_bytes);
        drop(files);
        let staged = match staged {
            Ok(st) => st,
            Err(why) => return Ok(from_refusal(&why, Some(ref_))),
        };
        let kept = Value::List(
            staged
                .iter()
                .map(|st| pydict! {"name" => Value::Str(pr(&st.name, text::FILE_LIMIT)), "bytes" => Value::Int(st.size), "sha256" => s(&st.sha256)})
                .collect(),
        );
        let sent = staged.len();
        let iso = isolation.map_or(Value::Null, s);
        let paths = Value::List(staged.iter().map(|st| s(&st.path)).collect());
        match d.call(&crate::seam::cdp_method("uploads", "DOM.setFileInputFiles"), Some(pydict! {"backendNodeId" => Value::Int(bid), "files" => paths}), Some(timeout), &[]) {
            Ok(_) => {}
            Err(Raise::Dialog { .. }) => {
                return Ok(result(
                    DIALOG_UNCONFIRMED_STATE,
                    &format!(
                        "iris sent {sent} file(s) to {label} and the page raised a dialog while Chrome was delivering them (its change handler runs INSIDE the call), so the input may ALREADY hold the files and the page's script is blocked on the dialog. The read-back was not made: nothing can be read while a dialog blocks the page. Not called uploaded, and not called refused"
                    ),
                    Some(ref_),
                    vec![("multiple", Value::Bool(multiple)), ("isolation", iso), ("page_can_read", Value::Bool(true)), ("staged", kept)],
                ));
            }
            Err(e) if e.is_browser_error() => {
                let said = e.message();
                if said.starts_with(CDP_REFUSED) {
                    return Ok(result(
                        DISPATCH_FAILED,
                        &format!("Chrome refused the files for {label} ({}); the input holds nothing the page can read", pr(&said, 200)),
                        Some(ref_),
                        vec![("multiple", Value::Bool(multiple)), ("staged", kept)],
                    ));
                }
                return Ok(result(
                    DISPATCH_FAILED,
                    &format!(
                        "iris sent {sent} file(s) to {label} and Chrome did not confirm it ({}): the input MAY already hold them and the page MAY be able to read them. Not called uploaded",
                        pr(&said, 200)
                    ),
                    Some(ref_),
                    vec![("multiple", Value::Bool(multiple)), ("isolation", iso), ("page_can_read", Value::Bool(true)), ("staged", kept)],
                ));
            }
            Err(e) => return Err(e),
        }
        match d.pump(READBACK_WAIT, false, true) {
            Ok(()) => {}
            Err(e) if e.is_browser_error() => {}
            Err(e) => return Err(e),
        }
        let origin = origin(d);
        let origin_value = origin.as_deref().map_or(Value::Null, s);
        let read = on_element(d, bid, READBACK_JS, timeout, None, false);
        let held = match read {
            Ok(h) => Some(h),
            Err(e) if e.is_browser_error() => None,
            Err(e) => return Err(e),
        };
        let parsed = held.as_ref().and_then(|h| {
            let Value::Dict(_) = h else { return None };
            let Some(Value::List(rows)) = h.get("files") else { return None };
            let mut got: Vec<(String, Value)> = Vec::new();
            for row in rows {
                let Value::List(pair) = row else { return None };
                if pair.len() != 2 {
                    return None;
                }
                let name = match &pair[0] {
                    Value::Str(t) => t.clone(),
                    other => iris_script::pyrepr::str_of(other),
                };
                got.push((name, pair[1].clone()));
            }
            let total = py_int(h.get("n")?)?;
            Some((got, total, h.get("connected") == Some(&Value::Bool(true))))
        });
        let Some((got, total, connected)) = parsed else {
            return Ok(result(
                READBACK,
                &format!("iris sent the files to {label} and could NOT read the input back, so it does not call this uploaded"),
                Some(ref_),
                vec![("multiple", Value::Bool(multiple)), ("origin", origin_value), ("isolation", iso), ("page_can_read", Value::Bool(true)), ("staged", kept)],
            ));
        };
        // THE NAMES ARE THE PAGE'S (a change handler can give the input a `File` named from a typed value). They leave here whole-ish and `scrub_typed` (the one choke point every step leaves
        // through) removes every typed credential from the `upload` block, including a secret that straddles the cut made here.
        let rows = Value::List(got.iter().take(MAX_FILES).map(|(n, sz)| pydict! {"name" => Value::Str(pr(n, text::FILE_LIMIT)), "bytes" => sz.clone()}).collect());
        let row_count = got.len().min(MAX_FILES);
        let shown = names(&got);
        let fields = |rows: Value| -> Vec<(&str, Value)> {
            vec![
                ("files", rows),
                ("count", Value::Int(total)),
                ("multiple", Value::Bool(multiple)),
                ("origin", origin_value.clone()),
                ("isolation", iso.clone()),
                ("page_can_read", Value::Bool(true)),
                ("staged", kept.clone()),
            ]
        };
        let want: Vec<(&str, i64)> = staged.iter().map(|st| (st.name.as_str(), st.size)).collect();
        if !connected {
            return Ok(result(
                READBACK,
                &format!("iris sent {} file(s) to {label} and it is no longer in the page (a handler removed it), so whatever it holds is not in any form the page will submit. Not uploaded", want.len()),
                Some(ref_),
                fields(rows),
            ));
        }
        if usize::try_from(total).ok() != Some(want.len()) {
            return Ok(result(
                READBACK,
                &format!("iris sent {} file(s) to {label} and the input now holds {total} ({shown}): the page cleared or rewrote it. Not uploaded", want.len()),
                Some(ref_),
                fields(rows),
            ));
        }
        let equal = got.len() == want.len() && got.iter().zip(&want).all(|((n, sz), (wn, ws))| n == wn && same_size(sz, *ws));
        if !equal {
            return Ok(result(
                READBACK,
                &format!(
                    "iris sent {} file(s) to {label} and the input now holds files with other names or sizes ({shown}): the page rewrote it, or Chrome took a file other than the copy iris made. Not uploaded",
                    want.len()
                ),
                Some(ref_),
                fields(rows),
            ));
        }
        Ok(result(
            UPLOADED,
            &format!(
                "uploaded {row_count} file(s) into {label} ({shown}). The page can now READ the content of each (it may keep it or send it to its server) and iris cannot see where it goes: {}",
                where_(origin.as_deref(), isolation)
            ),
            Some(ref_),
            fields(rows),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Seek;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("iris-up-unit-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    use std::path::PathBuf;

    #[test]
    fn a_source_that_grows_while_it_is_copied_is_torn_and_never_used() {
        let dir = scratch("torn");
        let src_path = dir.join("src.bin");
        fs::write(&src_path, vec![b'a'; 4096]).unwrap();
        let src = File::open(&src_path).unwrap();
        let dest = dir.join("dest.bin").to_string_lossy().into_owned();
        // nothing moves: the copy is whole, with the size and the SHA-256 of what was read
        match copy_one(&src, &dest, MIB).unwrap() {
            Copied::Done(n, sha) => assert_eq!((n, sha.len()), (4096, 64)),
            _ => panic!("an unmoved source is copied"),
        }
        fs::remove_file(&dest).unwrap();
        // a writer appends between the last read and the second look
        let appender = || {
            let mut f = OpenOptions::new().append(true).open(&src_path).unwrap();
            f.write_all(b"more").unwrap();
        };
        let src = File::open(&src_path).unwrap();
        assert!(matches!(copy_one_between(&src, &dest, MIB, &mut { appender }).unwrap(), Copied::Torn));
        // a writer that only touches the mtime is torn too
        fs::remove_file(&dest).unwrap();
        let src = File::open(&src_path).unwrap();
        let touch = || {
            let f = OpenOptions::new().write(true).open(&src_path).unwrap();
            f.set_modified(std::time::SystemTime::now() + Duration::from_secs(5)).unwrap();
        };
        assert!(matches!(copy_one_between(&src, &dest, MIB, &mut { touch }).unwrap(), Copied::Torn));
        let _ = fs::remove_dir_all(&dir);
    }

    use std::time::Duration;

    #[test]
    fn the_copy_reads_at_most_one_byte_past_the_cap_and_never_a_whole_chunk_more() {
        let dir = scratch("limit");
        let src_path = dir.join("src.bin");
        File::create(&src_path).unwrap().set_len(3 * 1024 * 1024).unwrap();
        let mut src = File::open(&src_path).unwrap();
        let dest = dir.join("dest.bin").to_string_lossy().into_owned();
        let limit = 1000;
        assert!(matches!(copy_one(&src, &dest, limit).unwrap(), Copied::TooBig));
        // a source of unbounded size (a device, a file that keeps growing) costs the cap plus ONE byte of reading, not a megabyte
        assert_eq!(src.stream_position().unwrap(), 1001);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_mount_point_is_the_kernels_and_a_plain_directory_or_a_link_to_one_is_not() {
        let dir = scratch("mount");
        fs::create_dir_all(dir.join("plain")).unwrap();
        std::os::unix::fs::symlink("/", dir.join("link-to-root")).unwrap();
        assert!(ismount("/"), "the filesystem root is its own parent");
        assert!(!ismount(&dir.join("plain").to_string_lossy()));
        assert!(!ismount(&dir.join("link-to-root").to_string_lossy()), "a link is never a mount point, whatever it names");
        assert!(!ismount(&dir.join("nothing").to_string_lossy()));
        let _ = fs::remove_dir_all(&dir);
    }
}
