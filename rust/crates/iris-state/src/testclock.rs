//! The test-only clock seam (P8-13, SPEC D-9 and C-30): `IRIS_TEST_CLOCK`, read as `iris/testclock.py` reads it.
//!
//! OFF unless a test turns it on, and a parseable value is NOT enough. The seam ARMS only when every state location iris
//! resolves lies inside ONE private directory D ([`private_root`]), so that a virtual clock can never reach another process's
//! leased session or the box's own state: a future start would let the box-wide reaper claim a live session, a past one would
//! make every real-clock reaper claim this process's. Armed, nothing spawns and nothing claims from elapsed time: a door that
//! would start a browser refuses with [`REFUSED`] ([`refusal`]), the way every door that answers `refused:busy` answers it.
//!
//! The value is `<start>[,<step>]`, finite and non-negative; anything else is IGNORED and the real clock is read, silently. The
//! Python reads each number with `float()`, which also takes Unicode digits; this reads ASCII digits, signs, one `.`, an exponent
//! and single underscores between digits (what `float()` takes of those). A value only the Python can read is a value this reads
//! as unarmed, the real clock: the safe direction.

use std::fs;
use std::path::Path;
use std::sync::Mutex;

use crate::contain::{dirname, normpath};
use crate::dirs::Env;

/// The one variable that turns the seam on.
pub const ENV: &str = "IRIS_TEST_CLOCK";
/// Seconds one reading advances the timeline when the value names no step.
pub const DEFAULT_STEP: f64 = 0.001;
/// What `monotonic` reads before any reading moves it. Not zero: a caller may treat a zero reading as "unset".
pub const MONOTONIC_BASE: f64 = 1000.0;
/// The state a refusal under the armed seam names.
pub const REFUSED: &str = "refused:test-clock";

/// Directories that are no one's private root however the variables line up.
const SHARED: [&str; 3] = ["/tmp", "/var/tmp", "/dev/shm"];

/// `float(text)` for the finite values, `None` otherwise (and `None` for `nan` and `inf`, which the Python reads and then
/// refuses as non-finite).
fn parse_float(text: &str) -> Option<f64> {
    let t = text.trim();
    let body = t.strip_prefix(['+', '-']).unwrap_or(t);
    // digits with single underscores between digits only: `1_0` is ten, `_1`, `1_` and `1__0` are not numbers
    let ok_underscores = |s: &str| !s.starts_with('_') && !s.ends_with('_') && !s.contains("__");
    if body.is_empty() || !body.bytes().all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-' | b'_')) {
        return None;
    }
    if !ok_underscores(body) || body.contains("_.") || body.contains("._") || body.contains("_e") || body.contains("e_") || body.contains("_E") || body.contains("E_") || body.contains("_+") || body.contains("_-") || body.contains("+_") || body.contains("-_") {
        return None;
    }
    let cleaned = t.replace('_', "");
    cleaned.parse::<f64>().ok().filter(|f| f.is_finite())
}

/// `testclock.parse`: `(start, step)` for `<start>[,<step>]` with finite, non-negative numbers, else `None`.
#[must_use]
pub fn parse(text: &str) -> Option<(f64, f64)> {
    let parts: Vec<&str> = text.split(',').map(str::trim).collect();
    if !(1..=2).contains(&parts.len()) {
        return None;
    }
    let mut nums = Vec::new();
    for p in parts {
        nums.push(parse_float(p).filter(|n| *n >= 0.0)?);
    }
    Some((nums[0], nums.get(1).copied().unwrap_or(DEFAULT_STEP)))
}

/// `os.path.realpath` of an absolute path: every symlink on the way resolved, a component that does not exist left as written.
/// A path with a symlink loop is returned with the unresolved remainder. `None` unless `value` is an absolute path (a relative
/// one would resolve against whatever directory the process started in).
fn realpath(value: &str) -> Option<String> {
    if value.is_empty() || value.contains('\0') || !value.starts_with('/') {
        return None;
    }
    let mut resolved: Vec<String> = Vec::new();
    let mut queue: Vec<String> = value.split('/').filter(|c| !c.is_empty() && *c != ".").map(str::to_string).rev().collect();
    let mut links = 0;
    while let Some(name) = queue.pop() {
        if name == ".." {
            resolved.pop();
            continue;
        }
        let candidate = format!("/{}", resolved.iter().chain(std::iter::once(&name)).cloned().collect::<Vec<_>>().join("/"));
        match fs::read_link(&candidate) {
            Ok(target) => {
                links += 1;
                if links > 40 {
                    queue.push(name);
                    let rest: Vec<String> = queue.into_iter().rev().collect();
                    return Some(normpath(&format!("/{}/{}", resolved.join("/"), rest.join("/"))));
                }
                let target = target.to_string_lossy().into_owned();
                if target.starts_with('/') {
                    resolved.clear();
                }
                queue.extend(target.split('/').filter(|c| !c.is_empty() && *c != ".").map(str::to_string).rev());
            }
            Err(_) => resolved.push(name),
        }
    }
    Some(format!("/{}", resolved.join("/")))
}

/// `os.path.commonpath([a, b])` for two absolute, normalised paths.
fn commonpath(a: &str, b: &str) -> String {
    let common: Vec<&str> = a.split('/').filter(|c| !c.is_empty()).zip(b.split('/').filter(|c| !c.is_empty())).take_while(|(x, y)| x == y).map(|(x, _)| x).collect();
    format!("/{}", common.join("/"))
}

fn inside(path: &str, root: &str) -> bool {
    path != root && commonpath(root, path) == root
}

fn is_link(path: &str) -> bool {
    fs::symlink_metadata(Path::new(path)).is_ok_and(|m| m.file_type().is_symlink())
}

/// `testclock.private_root`: the one private directory every state location of `env` lies inside, or `None`.
///
/// `IRIS_SESSIONS` and `IRIS_STATE` set and absolute, neither a symlink, in the same directory D (the realpath of the directory
/// each names); `HOME`, `TMPDIR`, `XDG_CONFIG_HOME`, `XDG_STATE_HOME` set, absolute and strictly inside D; `IRIS_ARTIFACT_ROOT`
/// and `IRIS_GRADUATION_KEY` inside D when they are set. D is never a filesystem root, a shared temp directory, an ancestor of
/// the account's real home, or the real `~/.local/state/iris` or `~/.config/iris` or anything inside them.
#[must_use]
pub fn private_root(env: &dyn Env) -> Option<String> {
    let mut dirs = Vec::new();
    for name in ["IRIS_SESSIONS", "IRIS_STATE"] {
        let value = env.get(name)?;
        realpath(&value)?;
        if is_link(&value) {
            return None;
        }
        dirs.push(realpath(&dirname(&value))?);
    }
    let root = dirs[0].clone();
    if dirs[1] != root || root == dirname(&root) || SHARED.contains(&root.as_str()) {
        return None;
    }
    for name in ["HOME", "TMPDIR", "XDG_CONFIG_HOME", "XDG_STATE_HOME"] {
        let got = realpath(&env.get(name)?)?;
        if !inside(&got, &root) {
            return None;
        }
    }
    for name in ["IRIS_ARTIFACT_ROOT", "IRIS_GRADUATION_KEY"] {
        if let Some(v) = env.get(name).filter(|v| !v.is_empty()) {
            if !realpath(&v).is_some_and(|got| inside(&got, &root)) {
                return None;
            }
        }
    }
    if let Some(home) = crate::dirs::passwd_home().and_then(|h| realpath(&h)) {
        let theirs = [format!("{home}/.local/state/iris"), format!("{home}/.config/iris")];
        if root == home || commonpath(&root, &home) == root {
            return None;
        }
        if theirs.iter().any(|t| root == *t || [root.as_str(), t.as_str()].contains(&commonpath(&root, t).as_str())) {
            return None;
        }
    }
    Some(root)
}

/// [`private_root`] for a binary that REAPS AND DELETES (the test binary), which needs more than a clock does: `TMPDIR` must also
/// EXIST and be a real directory (`private_root` leaves a missing path as written, so a `TMPDIR` that was never made passed, the
/// binary fell back to the box's `/tmp` for its profile-directory judgement and deleted a directory there: audit MED-3, review MED).
/// Stricter than `testclock.private_root` of the frozen Python, which is a rule about a clock.
#[must_use]
pub fn sandbox_root(env: &dyn Env) -> Option<String> {
    let root = private_root(env)?;
    let tmp = realpath(&env.get("TMPDIR")?)?;
    fs::symlink_metadata(&tmp).ok()?.is_dir().then_some(root)
}

/// One virtual timeline: `ticks * step + slept` seconds past `start`. Every reading advances it.
pub struct Clock {
    start: f64,
    step: f64,
    state: Mutex<(u64, f64)>,
}

impl Clock {
    #[must_use]
    pub fn new(start: f64, step: f64) -> Clock {
        Clock { start, step, state: Mutex::new((0, 0.0)) }
    }

    fn read(&self) -> f64 {
        let mut s = self.state.lock().expect("clock lock");
        let elapsed = s.0 as f64 * self.step + s.1;
        s.0 += 1;
        elapsed
    }

    /// `time.time()`.
    pub fn time(&self) -> f64 {
        self.start + self.read()
    }

    /// `time.monotonic()` and `time.perf_counter()`.
    pub fn monotonic(&self) -> f64 {
        MONOTONIC_BASE + self.read()
    }

    /// `time.sleep(seconds)`: sleeps for real, then moves the timeline by the seconds it was asked for.
    pub fn sleep(&self, seconds: f64) {
        if seconds.is_finite() && seconds > 0.0 {
            std::thread::sleep(std::time::Duration::from_secs_f64(seconds));
        }
        self.state.lock().expect("clock lock").1 += seconds;
    }
}

/// `testclock.install`: the armed clock when `env` names one AND a private root, else `None` (the real clock).
#[must_use]
pub fn arm(env: &dyn Env) -> Option<Clock> {
    let (start, step) = parse(&env.get(ENV)?)?;
    private_root(env)?;
    Some(Clock::new(start, step))
}

/// `testclock.refusal`: the reason a door gives for refusing to `what` while the seam is armed; it starts with the state.
#[must_use]
pub fn refusal(what: &str) -> String {
    format!(
        "{REFUSED}: IRIS_TEST_CLOCK is armed in this process, so the clock is virtual and iris will not {what} (a verdict or a wait \
         read off a virtual clock would be false). Unset IRIS_TEST_CLOCK for a real run"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn the_value_is_start_and_an_optional_step() {
        assert_eq!(parse("1700000000"), Some((1_700_000_000.0, DEFAULT_STEP)));
        assert_eq!(parse("1700000000,0.25"), Some((1_700_000_000.0, 0.25)));
        assert_eq!(parse(" 5 , 1e-3 "), Some((5.0, 0.001)));
        assert_eq!(parse("1_000,2"), Some((1000.0, 2.0)));
        for bad in ["", ",", "1,2,3", "-1", "1,-2", "nan", "inf", "1e999", "abc", "1__0", "_1", "1_", "0x10"] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_clock_advances_one_step_per_reading_and_sleep_moves_it() {
        let c = Clock::new(100.0, 0.5);
        assert_eq!(c.time(), 100.0);
        assert_eq!(c.time(), 100.5);
        assert_eq!(c.monotonic(), MONOTONIC_BASE + 1.0);
        c.sleep(0.25); // sleeps for real, then moves the timeline by the seconds it was asked for
        assert_eq!(c.time(), 100.0 + 3.0 * 0.5 + 0.25);
    }

    #[test]
    fn it_arms_only_inside_one_private_root() {
        let d = std::env::temp_dir().join(format!("iris-state-clk-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("home")).unwrap();
        let p = |s: &str| d.join(s).to_string_lossy().into_owned();
        let mut e: HashMap<String, String> = HashMap::new();
        for (k, v) in [("IRIS_SESSIONS", p("sessions.json")), ("IRIS_STATE", p("servers.json")), ("HOME", p("home")), ("TMPDIR", p("home/tmp")),
                       ("XDG_CONFIG_HOME", p("home/c")), ("XDG_STATE_HOME", p("home/s")), (ENV, "1700000000,0.25".to_string())] {
            e.insert(k.to_string(), v);
        }
        assert!(arm(&e).is_some(), "all six inside one directory arms");
        e.insert("HOME".into(), "/home/elsewhere".into());
        assert!(arm(&e).is_none(), "a HOME outside the root does not arm");
        e.insert("HOME".into(), p("home"));
        e.insert(ENV.into(), "garbage".into());
        assert!(arm(&e).is_none());
        e.insert(ENV.into(), "1,0.1".into());
        e.insert("IRIS_ARTIFACT_ROOT".into(), "/elsewhere".into());
        assert!(arm(&e).is_none(), "an artifact root outside the root does not arm");
        let _ = fs::remove_dir_all(&d);
    }
}
