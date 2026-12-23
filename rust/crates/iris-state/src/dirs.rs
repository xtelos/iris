//! Per-OS directories (SPEC supervisor table) and the temp directory.
//!
//! Every location is a function of the environment, passed in as an [`Env`], so a test resolves a private tree and never reads
//! the box's own variables, and the three platforms can be asked from one machine. The Linux answers are the frozen Python's,
//! character for character (the two implementations must open the SAME `sessions.json`, C-5): `IRIS_SESSIONS` and
//! `IRIS_STATE` override the file, else `$XDG_STATE_HOME` (an EMPTY value counts as unset, a relative one is kept as the Python
//! keeps it) or `~/.local/state`, then `iris/sessions.json`. The macOS and Windows answers are the table's, computed and
//! unit-tested here and RUN on neither OS (the rows that own them are held: macOS P8-24, Windows P8-25), so they are claims of
//! the table and not measurements.
//!
//! What a path function never does: touch the disk, create a directory or read the real environment on its own.

use std::collections::HashMap;
use std::path::PathBuf;

/// The environment a location is resolved from. `Sync` because a host that several threads share (P8-34, the MCP server) reads it from each.
pub trait Env: Sync {
    /// The variable's value, or `None` when it is unset OR set to something that is not UTF-8 (see [`Env::not_unicode`]).
    fn get(&self, name: &str) -> Option<String>;

    /// Is the variable SET to bytes that are not UTF-8? The Python reads such a value through surrogateescape and uses it, so
    /// "unset" would be a different answer: a location resolver must REFUSE on this, never fall back to a default (which could be
    /// the box's real state file). Defaults to false for an environment that cannot hold one.
    fn not_unicode(&self, _name: &str) -> bool {
        false
    }
}

/// This process's own environment (a binary at its edge; never a test, never a library function on its own).
pub struct ProcessEnv;

impl Env for ProcessEnv {
    fn get(&self, name: &str) -> Option<String> {
        std::env::var_os(name).and_then(|v| v.into_string().ok())
    }

    fn not_unicode(&self, name: &str) -> bool {
        std::env::var_os(name).is_some_and(|v| v.to_str().is_none())
    }
}

impl Env for HashMap<String, String> {
    fn get(&self, name: &str) -> Option<String> {
        HashMap::get(self, name).cloned()
    }
}

/// The three tiers (SPEC C-23).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Platform {
    Linux,
    MacOs,
    Windows,
}

impl Platform {
    /// The platform this binary was built for.
    #[must_use]
    pub fn current() -> Platform {
        if cfg!(target_os = "macos") {
            Platform::MacOs
        } else if cfg!(windows) {
            Platform::Windows
        } else {
            Platform::Linux
        }
    }
}

/// Why a location could not be named.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirsError {
    /// No `HOME` (or `USERPROFILE`, `APPDATA`, `LOCALAPPDATA` on Windows) and no way to ask the password database.
    NoHome,
    /// A variable the location depends on is SET but not UTF-8: refused, never read as unset (see [`Env::not_unicode`]).
    NotUnicode(&'static str),
}

/// The variable, refusing when it is set but not representable.
fn var(env: &dyn Env, name: &'static str) -> Result<Option<String>, DirsError> {
    if env.not_unicode(name) { Err(DirsError::NotUnicode(name)) } else { Ok(env.get(name)) }
}

/// `os.path.expanduser("~")`: `HOME` when SET (even empty), its trailing slashes stripped (so `/` becomes the empty string and
/// `~/x` is `/x`), else the password database's home for the current uid (read from `/etc/passwd`).
fn expanduser_home(env: &dyn Env) -> Result<String, DirsError> {
    if let Some(home) = var(env, "HOME")? {
        return Ok(home.trim_end_matches('/').to_string());
    }
    passwd_home().ok_or(DirsError::NoHome)
}

/// The home directory of the current uid in `/etc/passwd`.
#[cfg(unix)]
#[must_use]
pub fn passwd_home() -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    // the owner of /proc/self is the process's uid (no libc call, so no `unsafe` and no crate)
    let own = std::fs::metadata("/proc/self").ok()?.uid();
    let text = std::fs::read_to_string("/etc/passwd").ok()?;
    text.lines().find_map(|line| {
        let f: Vec<&str> = line.split(':').collect();
        (f.len() >= 6 && f[2].parse::<u32>().ok() == Some(own)).then(|| f[5].to_string())
    })
}

fn nonempty(env: &dyn Env, name: &'static str) -> Result<Option<String>, DirsError> {
    Ok(var(env, name)?.filter(|v| !v.is_empty()))
}

/// `os.path.join(base, "iris")`: a base that already ends in a slash gets none added (so `/c/` is `/c/iris`, `/c//` is `/c//iris`), because
/// a doubled slash is a different printed path from the Python's.
fn join_iris(base: &str) -> String {
    if base.ends_with('/') { format!("{base}iris") } else { format!("{base}/iris") }
}

/// The directory iris keeps state in (the registries, their locks, the slot files, the artifacts), as text.
pub fn state_dir(platform: Platform, env: &dyn Env) -> Result<String, DirsError> {
    match platform {
        Platform::Linux => {
            let base = match nonempty(env, "XDG_STATE_HOME")? {
                Some(b) => b,
                None => format!("{}/.local/state", expanduser_home(env)?),
            };
            Ok(join_iris(&base))
        }
        Platform::MacOs => Ok(format!("{}/Library/Application Support/iris", expanduser_home(env)?)),
        // State is never roaming: it holds pids and locks.
        Platform::Windows => nonempty(env, "LOCALAPPDATA")?.map(|d| format!("{d}\\iris")).ok_or(DirsError::NoHome),
    }
}

/// The directory iris reads configuration from (profiles, flows, credentials), as text. On Linux a RELATIVE `XDG_CONFIG_HOME` is
/// ignored, as the XDG rule says and as the Python's `paths.config_flows_dir` does: a relative value would resolve against
/// whatever directory the process started in.
pub fn config_dir(platform: Platform, env: &dyn Env) -> Result<String, DirsError> {
    match platform {
        Platform::Linux => {
            let base = match nonempty(env, "XDG_CONFIG_HOME")?.filter(|b| b.starts_with('/')) {
                Some(b) => b,
                None => format!("{}/.config", expanduser_home(env)?),
            };
            Ok(join_iris(&base))
        }
        Platform::MacOs => Ok(format!("{}/Library/Application Support/iris", expanduser_home(env)?)),
        Platform::Windows => nonempty(env, "APPDATA")?.map(|d| format!("{d}\\iris")).ok_or(DirsError::NoHome),
    }
}

/// The directory iris keeps data it downloaded in (the pinned browser of `iris browser install`, P8-21), as text. It is neither
/// state (no pids or locks) nor configuration, so it is its own location: on Linux `$XDG_DATA_HOME/iris` (an EMPTY or RELATIVE
/// value counts as unset, the XDG rule) or `~/.local/share/iris`. The frozen Python has no such directory, so nothing here has
/// to agree with it; the macOS and Windows answers are the table's claim, as the others in this file are.
pub fn data_dir(platform: Platform, env: &dyn Env) -> Result<String, DirsError> {
    match platform {
        Platform::Linux => {
            let base = match nonempty(env, "XDG_DATA_HOME")?.filter(|b| b.starts_with('/')) {
                Some(b) => b,
                None => format!("{}/.local/share", expanduser_home(env)?),
            };
            Ok(format!("{base}/iris"))
        }
        Platform::MacOs => Ok(format!("{}/Library/Application Support/iris", expanduser_home(env)?)),
        // downloaded programs are not roaming data
        Platform::Windows => nonempty(env, "LOCALAPPDATA")?.map(|d| format!("{d}\\iris")).ok_or(DirsError::NoHome),
    }
}

/// `os.path.expanduser("~")` as [`state_dir`] and the others read it: `HOME` when set, else the password database.
pub fn home(env: &dyn Env) -> Result<String, DirsError> {
    expanduser_home(env)
}

/// `session.state_path()`: where the session records live. `IRIS_SESSIONS` overrides, for tests and probes.
pub fn sessions_file(platform: Platform, env: &dyn Env) -> Result<String, DirsError> {
    if let Some(over) = nonempty(env, "IRIS_SESSIONS")? {
        return Ok(over);
    }
    let sep = if platform == Platform::Windows { "\\" } else { "/" };
    Ok(format!("{}{sep}sessions.json", state_dir(platform, env)?))
}

/// `servers.state_path()`: where the dev-server records live. `IRIS_STATE` overrides.
pub fn servers_file(platform: Platform, env: &dyn Env) -> Result<String, DirsError> {
    if let Some(over) = nonempty(env, "IRIS_STATE")? {
        return Ok(over);
    }
    let sep = if platform == Platform::Windows { "\\" } else { "/" };
    Ok(format!("{}{sep}servers.json", state_dir(platform, env)?))
}

/// Why the temp root could not be decided. The Rust never GUESSES a temp root: every profile-directory judgement is made against it,
/// so one that differs from the Python's would confirm none of the Python's records and the next write would erase them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TempDirError {
    /// `TMPDIR`, `TEMP` or `TMP` is set but not UTF-8 (see [`Env::not_unicode`]).
    NotUnicode(&'static str),
    /// No candidate took a probe file. `tempfile` would fall back to the current directory here, and the Rust does not: a profile
    /// directory whose parent is whatever directory the process started in is not a parent to trust. Named, and nothing is written.
    NoUsableCandidate,
    /// The OS random source could not be read.
    NoRandom,
}

/// `tempfile._candidate_tempdir_list` minus its last resort (the current directory): `TMPDIR`, `TEMP`, `TMP` when set and not empty,
/// then `/tmp`, `/var/tmp`, `/usr/tmp`.
pub fn temp_candidates(env: &dyn Env) -> Result<Vec<String>, TempDirError> {
    let mut out = Vec::new();
    for name in ["TMPDIR", "TEMP", "TMP"] {
        if env.not_unicode(name) {
            return Err(TempDirError::NotUnicode(name));
        }
        if let Some(v) = env.get(name).filter(|v| !v.is_empty()) {
            out.push(v);
        }
    }
    out.extend(["/tmp", "/var/tmp", "/usr/tmp"].iter().map(|s| (*s).to_string()));
    Ok(out)
}

/// `tempfile._RandomNameSequence`: eight characters of `[a-z0-9_]`, from the OS random source (`/dev/urandom`), without modulo bias.
pub struct RandomNames {
    source: std::fs::File,
}

impl RandomNames {
    pub fn new() -> Result<RandomNames, TempDirError> {
        std::fs::File::open("/dev/urandom").map(|source| RandomNames { source }).map_err(|_| TempDirError::NoRandom)
    }

    pub fn next_name(&mut self) -> Result<String, TempDirError> {
        use std::io::Read;
        const CHARS: &[u8; 37] = b"abcdefghijklmnopqrstuvwxyz0123456789_";
        let mut name = String::with_capacity(8);
        let mut buf = [0u8; 32];
        while name.len() < 8 {
            self.source.read_exact(&mut buf).map_err(|_| TempDirError::NoRandom)?;
            for &b in &buf {
                // 222 = 6 * 37: a byte at or above it would make the low characters likelier
                if b < 222 && name.len() < 8 {
                    name.push(CHARS[usize::from(b) % 37] as char);
                }
            }
        }
        Ok(name)
    }
}

/// `tempfile._get_default_tempdir` over `candidates`: for each, up to 100 random names are tried with `O_CREAT|O_EXCL` (mode 0600),
/// the file is written and unlinked, and the directory is the root on the first success. An existing file at a name (a planted one
/// included) is `FileExistsError`: the next name is tried, so a name nobody can predict cannot be used to move the root. Any other
/// error, or 100 collisions, moves on to the next candidate. `next_name` supplies the names (a test supplies colliding ones).
pub fn pick_temp_dir(candidates: &[String], next_name: &mut dyn FnMut() -> Result<String, TempDirError>) -> Result<String, TempDirError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    for dir in candidates {
        let dir = if dir == "." { ".".to_string() } else { absolute(dir) };
        for _ in 0..100 {
            let probe = PathBuf::from(&dir).join(next_name()?);
            match std::fs::OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(&probe) {
                Ok(mut f) => {
                    let wrote = f.write_all(b"blat").is_ok();
                    drop(f);
                    let removed = std::fs::remove_file(&probe).is_ok();
                    if wrote && removed {
                        return Ok(dir);
                    }
                    break; // any other error: no point trying more names in this directory
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(_) => break,
            }
        }
    }
    Err(TempDirError::NoUsableCandidate)
}

/// `tempfile.gettempdir()`: the candidates of [`temp_candidates`], probed as [`pick_temp_dir`] does, with OS-random names.
pub fn temp_dir(env: &dyn Env) -> Result<String, TempDirError> {
    let candidates = temp_candidates(env)?;
    let mut names = RandomNames::new()?;
    pick_temp_dir(&candidates, &mut || names.next_name())
}

/// `os.path.abspath` for text that may be relative: joined to the current directory and normalised.
fn absolute(path: &str) -> String {
    if path.starts_with('/') {
        return crate::contain::normpath(path);
    }
    match std::env::current_dir() {
        Ok(cwd) => crate::contain::normpath(&format!("{}/{path}", cwd.display())),
        Err(_) => crate::contain::normpath(path),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs.iter().map(|(k, v)| ((*k).to_string(), (*v).to_string())).collect()
    }

    #[test]
    fn linux_is_the_pythons_state_path() {
        let e = env(&[("HOME", "/home/u"), ("XDG_STATE_HOME", "/x/state")]);
        assert_eq!(sessions_file(Platform::Linux, &e).unwrap(), "/x/state/iris/sessions.json");
        assert_eq!(servers_file(Platform::Linux, &e).unwrap(), "/x/state/iris/servers.json");
        let e = env(&[("HOME", "/home/u")]);
        assert_eq!(sessions_file(Platform::Linux, &e).unwrap(), "/home/u/.local/state/iris/sessions.json");
        // an EMPTY XDG_STATE_HOME is unset, a relative one is kept (the Python keeps it)
        let e = env(&[("HOME", "/home/u"), ("XDG_STATE_HOME", "")]);
        assert_eq!(state_dir(Platform::Linux, &e).unwrap(), "/home/u/.local/state/iris");
        let e = env(&[("HOME", "/home/u"), ("XDG_STATE_HOME", "rel")]);
        assert_eq!(state_dir(Platform::Linux, &e).unwrap(), "rel/iris");
        // HOME=/ strips to the empty string, as `expanduser` does
        let e = env(&[("HOME", "/")]);
        assert_eq!(state_dir(Platform::Linux, &e).unwrap(), "/.local/state/iris");
    }

    #[test]
    fn the_overrides_win_on_every_platform() {
        let e = env(&[("IRIS_SESSIONS", "/p/s.json"), ("IRIS_STATE", "/p/v.json")]);
        for p in [Platform::Linux, Platform::MacOs, Platform::Windows] {
            assert_eq!(sessions_file(p, &e).unwrap(), "/p/s.json");
            assert_eq!(servers_file(p, &e).unwrap(), "/p/v.json");
        }
        let e = env(&[("IRIS_SESSIONS", "")]);
        assert_eq!(sessions_file(Platform::Linux, &env(&[("HOME", "/h")])).unwrap(), "/h/.local/state/iris/sessions.json");
        assert!(sessions_file(Platform::Windows, &e).is_err());
    }

    #[test]
    fn config_ignores_a_relative_xdg_config_home() {
        assert_eq!(config_dir(Platform::Linux, &env(&[("HOME", "/h"), ("XDG_CONFIG_HOME", "rel")])).unwrap(), "/h/.config/iris");
        assert_eq!(config_dir(Platform::Linux, &env(&[("HOME", "/h"), ("XDG_CONFIG_HOME", "/c")])).unwrap(), "/c/iris");
    }

    #[test]
    fn a_trailing_slash_on_the_base_is_one_slash_as_os_path_join_prints_it() {
        // `os.path.join("/c/", "iris")` is `/c/iris`; a base that already ends in a slash gets no second one (a doubled slash is a different printed path)
        assert_eq!(config_dir(Platform::Linux, &env(&[("HOME", "/h"), ("XDG_CONFIG_HOME", "/c/")])).unwrap(), "/c/iris");
        assert_eq!(state_dir(Platform::Linux, &env(&[("HOME", "/h"), ("XDG_STATE_HOME", "/s/")])).unwrap(), "/s/iris");
        // only ONE is dropped: `os.path.join("/c//", "iris")` keeps the base's own two
        assert_eq!(config_dir(Platform::Linux, &env(&[("HOME", "/h"), ("XDG_CONFIG_HOME", "/c//")])).unwrap(), "/c//iris");
        // the root itself: `os.path.join("/", "iris")` is `/iris`
        assert_eq!(config_dir(Platform::Linux, &env(&[("HOME", "/h"), ("XDG_CONFIG_HOME", "/")])).unwrap(), "/iris");
    }

    #[test]
    fn data_is_xdg_data_home_when_absolute_else_the_local_share_directory() {
        assert_eq!(data_dir(Platform::Linux, &env(&[("HOME", "/h"), ("XDG_DATA_HOME", "/d")])).unwrap(), "/d/iris");
        assert_eq!(data_dir(Platform::Linux, &env(&[("HOME", "/h")])).unwrap(), "/h/.local/share/iris");
        assert_eq!(data_dir(Platform::Linux, &env(&[("HOME", "/h"), ("XDG_DATA_HOME", "rel")])).unwrap(), "/h/.local/share/iris");
        assert_eq!(data_dir(Platform::Linux, &env(&[("HOME", "/h"), ("XDG_DATA_HOME", "")])).unwrap(), "/h/.local/share/iris");
        assert_eq!(data_dir(Platform::MacOs, &env(&[("HOME", "/Users/u")])).unwrap(), "/Users/u/Library/Application Support/iris");
        assert_eq!(data_dir(Platform::Windows, &env(&[("LOCALAPPDATA", "C:\\L")])).unwrap(), "C:\\L\\iris");
        assert!(data_dir(Platform::Windows, &env(&[])).is_err());
    }

    #[test]
    fn macos_and_windows_are_the_tables_claim() {
        let e = env(&[("HOME", "/Users/u"), ("APPDATA", "C:\\U\\AppData\\Roaming"), ("LOCALAPPDATA", "C:\\U\\AppData\\Local")]);
        assert_eq!(state_dir(Platform::MacOs, &e).unwrap(), "/Users/u/Library/Application Support/iris");
        assert_eq!(config_dir(Platform::MacOs, &e).unwrap(), "/Users/u/Library/Application Support/iris");
        assert_eq!(state_dir(Platform::Windows, &e).unwrap(), "C:\\U\\AppData\\Local\\iris");
        assert_eq!(config_dir(Platform::Windows, &e).unwrap(), "C:\\U\\AppData\\Roaming\\iris");
    }
}
