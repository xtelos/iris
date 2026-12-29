//! The live take's switch, its answer shape and the doors it judges a path by (`iris/live_take.py`, P8-46 stage 1).
//!
//! `iris_record_start` and `iris_record_stop` bracket an agent's real drive of a session. This module holds what both tools decide BEFORE a camera exists: the human's
//! switch ([`ENV`], read once from the server's own environment, never from a tool argument), the two caps the human may only LOWER, the one shape of every answer
//! ([`result`], every key of [`RESULT_KEYS`] on every path), and the out-path doors a film is judged by ([`check_out`], [`default_out`], [`shown_path`]).
//!
//! The take itself (the lifecycle, the pump, the camera and its shield, the tab follow, the caps inside a call) is not here yet: it is the later stages of the P8-46 plan in
//! `docs/phase8/SESSION-MAP.md`. Until it lands a start that passes every refusal below answers `refused:not-native` in the tool, never a half take.
//!
//! WHAT THIS KEEPS FROM THE FROZEN MODULE: recording is never evidence (`verdict` is `None` on every path, a state word here is never a pass word), and the switch is exactly
//! the digit `1` ("0", "", "true", " 1" and every other value are off: a lever that reads truthiness reads the string "false" as on).

use std::sync::Mutex;

use iris_os::path;
use iris_state::dirs::Env;
use iris_state::outpath::Door;
use iris_verdict::{pystr, Value};

/// `live_take.ENV`: the human's switch, read from the SERVER's environment like `IRIS_UPLOAD_ROOTS`. An MCP caller cannot set it, so an agent cannot turn recording on for itself.
pub const ENV: &str = "IRIS_LIVE_RECORDING";

/// A refusal dispatched nothing; `take-started` and `logged` are readings (`arms::OK_STATES`), never a verdict and never a pass.
pub const OFF: &str = "refused:live-recording-off";
pub const NO_TAKE: &str = "refused:no-live-take";
pub const RUNNING: &str = "refused:live-take-running";
pub const ELSEWHERE: &str = "refused:live-take-elsewhere";
pub const STARTED: &str = "take-started";
pub const LOGGED: &str = "logged";
/// The camera's endings (a later stage): `recorded` is a reading, never a pass; the other two are `unverified` arms.
pub const RECORDED: &str = "recorded";
pub const FAILED: &str = "unverified:live-take-failed";
pub const PARTIAL: &str = "unverified:live-take-partial";
/// A take that existed and whose log could not be built: never `logged` and never null (null means nobody was recording).
pub const LOST: &str = "unverified:live-take-lost";

/// The same bytes as `recorder._MP4_SAMPLE`: the sample the out-path door judges an overwrite with, so a path this build accepts is a path the camera will accept.
pub const OUT_SAMPLE: &[u8] = b"\0\0\0\x18ftypisom";

/// The tools whose own calls are never part of a take.
pub const OWN_TOOLS: [&str; 2] = ["iris_record_start", "iris_record_stop"];

/// Every key a result of either tool carries, on EVERY path (the repo's fixed-shape rule), in the frozen module's order.
pub const RESULT_KEYS: [&str; 18] = [
    "state", "arm", "session", "reason", "filmed", "verdict", "ended_by", "out", "outside_root", "started_at_step", "seconds", "steps", "steps_total", "calls", "calls_total", "truncated",
    "frames_between_calls", "pump",
];
/// The camera's three keys, after the pump's (`film`, `sidecar`, `camera`): `None` without a camera.
pub const CAMERA_KEYS: [&str; 3] = ["film", "sidecar", "camera"];

/// The longest a take runs: 1800 s from the start. Nothing raises it: the human's environment may only LOWER it.
pub const WALL_CAP_S: f64 = 1800.0;
/// The most film written to the part file: 80 MiB (`live_film.PARSE_MAX_BYTES` is 96 MiB, the most a server parses). Lowered only by [`SPOOL_CAP_ENV`].
pub const SPOOL_CAP_BYTES: u64 = 80 << 20;
/// The artifact root's free-space guard (not environment-readable).
pub const MIN_FREE_BYTES: u64 = 256 << 20;
pub const WALL_CAP_ENV: &str = "IRIS_LIVE_WALL_CAP_S";
pub const SPOOL_CAP_ENV: &str = "IRIS_LIVE_SPOOL_CAP_BYTES";

/// `live_film.DEFAULT_NAMES`: what an earlier take with the same number leaves (the film, its prefix, either sidecar).
pub const DEFAULT_NAMES: [&str; 4] = ["take-{}.mp4", "take-{}.mp4.partial", "take-{}.mp4.json", "take-{}.mp4.lost.json"];

/// What the server loaded at start: the switch and the two caps, or nothing yet (a read before the load reads the environment, as the frozen `enabled()` does).
#[derive(Clone, Copy)]
struct Loaded {
    enabled: bool,
    wall: f64,
    spool: u64,
}

static LOADED: Mutex<Option<Loaded>> = Mutex::new(None);

/// `live_take.lower_cap`: the cap an environment value asks for, never above `ceiling`. A finite number above zero is `min(value, ceiling)`; anything else (unset, empty, text,
/// zero, negative, NaN, infinity, a bool-ish word) is `ceiling`. There is no way to RAISE a cap.
#[must_use]
pub fn lower_cap(raw: Option<&str>, ceiling: f64) -> f64 {
    let Some(value) = raw.and_then(pystr::float_from_str) else { return ceiling };
    if value.is_nan() || value.is_infinite() || value <= 0.0 {
        return ceiling;
    }
    value.min(ceiling)
}

/// What the environment says: the switch (exactly the digit `1`) and the two caps' lower bounds.
fn read(env: &dyn Env) -> Loaded {
    let spool = lower_cap(env.get(SPOOL_CAP_ENV).as_deref(), SPOOL_CAP_BYTES as f64);
    Loaded { enabled: env.get(ENV).as_deref() == Some("1"), wall: lower_cap(env.get(WALL_CAP_ENV).as_deref(), WALL_CAP_S), spool: spool as u64 }
}

/// `live_take.load_flag`: read the switch once (the server calls this at start, as it loads `IRIS_UPLOAD_ROOTS`), and the two caps' LOWER bounds beside it.
pub fn load_flag(env: &dyn Env) -> bool {
    let loaded = read(env);
    *LOADED.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(loaded);
    loaded.enabled
}

fn loaded(env: &dyn Env) -> Loaded {
    let held = *LOADED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    match held {
        Some(l) => l,
        None => {
            load_flag(env);
            (*LOADED.lock().unwrap_or_else(std::sync::PoisonError::into_inner)).unwrap_or(Loaded { enabled: false, wall: WALL_CAP_S, spool: SPOOL_CAP_BYTES })
        }
    }
}

/// `live_take.enabled`: the switch as the server loaded it (or, before a load, as the environment says now).
#[must_use]
pub fn enabled(env: &dyn Env) -> bool {
    loaded(env).enabled
}

/// `live_take.wall_cap`: the wall cap in force, never above [`WALL_CAP_S`].
#[must_use]
pub fn wall_cap(env: &dyn Env) -> f64 {
    loaded(env).wall
}

/// `live_take.spool_cap`: the spool cap in force, never above [`SPOOL_CAP_BYTES`].
#[must_use]
pub fn spool_cap(env: &dyn Env) -> u64 {
    loaded(env).spool
}

/// `live_take.result`: the one shape of every answer: all of [`RESULT_KEYS`] and the camera's three, `filmed` false and `verdict` null unless a caller says otherwise (nothing
/// here ever does), the arm stamped last.
#[must_use]
pub fn result(state: &str, sid: Option<&str>, reason: Option<&str>) -> Value {
    let mut out = Value::Dict(RESULT_KEYS.iter().chain(CAMERA_KEYS.iter()).map(|k| ((*k).to_string(), Value::Null)).collect());
    out.insert("state", Value::Str(state.to_string()));
    out.insert("session", sid.map_or(Value::Null, |s| Value::Str(s.to_string())));
    out.insert("reason", reason.map_or(Value::Null, |s| Value::Str(s.to_string())));
    out.insert("filmed", Value::Bool(false));
    out.insert("verdict", Value::Null);
    iris_verdict::arms::stamp(&mut out);
    out
}

/// The answer of a call on a server whose switch is off: judged BEFORE the arguments and before the session is looked up, so a server with recording off looks at nothing.
#[must_use]
pub fn off() -> Value {
    result(OFF, None, Some(&format!("live recording is OFF on this server: the human turns it on with {ENV}=1 in the server's environment, and nothing was done")))
}

/// `live_take.check_out`: `(refusal, resolved path)` for the path the film will be written to. Judged by the ONE out-path door, which only judges: a path outside the artifact
/// root is refused unless the caller said `outside_root`, a sensitive location and a symlink are refused always. Writes nothing and makes no directory.
#[must_use]
pub fn check_out(door: &Door, out: &str, outside_root: bool) -> (Option<String>, Option<String>) {
    if let Some(why) = door.out_check(out, OUT_SAMPLE, outside_root, &[]) {
        return (Some(why), None);
    }
    match door.out_target(out, outside_root) {
        Ok(path) => (None, Some(path)),
        // a path the door cannot name is refused in the door's own words (the frozen `out_target` raises, which `_call` would answer as a tool error)
        Err(why) => (Some(why), None),
    }
}

/// `live_film.default_out`: `(path, why)`, where a take with no `out` is written: `<session artifact dir>/take-<k>.mp4`, with the first `k` no earlier take (a film, its
/// `.partial` or either sidecar) holds. The session's own directory is used when it lies inside the artifact root, else the same layout UNDER the root, so a default always lands
/// somewhere the door admits. The caller judges the path with [`check_out`] like any other `out`.
///
/// # Errors
/// The words the frozen function returns: no id, or 999 takes already.
pub fn default_out(door: &Door, sid: &str, artifact_dir: &str) -> Result<String, String> {
    if sid.is_empty() {
        return Err("this session has no id, so there is no default place for the film: pass `out`".to_string());
    }
    let inside = !artifact_dir.is_empty() && crate::downloads_fs::rel_to_root(door, artifact_dir).is_some();
    let base = if inside {
        artifact_dir.to_string()
    } else {
        let root = door.artifact_root()?;
        path::separated(path::trim_trailing_separators(&root), sid)
    };
    for k in 1..1000 {
        let taken = DEFAULT_NAMES.iter().any(|n| std::fs::symlink_metadata(path::separated(path::trim_trailing_separators(&base), &n.replace("{}", &k.to_string()))).is_ok());
        if !taken {
            return Ok(path::separated(path::trim_trailing_separators(&base), &format!("take-{k}.mp4")));
        }
    }
    Err("the session's artifact directory holds 999 takes already: pass `out`".to_string())
}

/// `live_take.shown_path`: a path as a RESULT says it: relative to the artifact root when inside it, else exactly the path the caller consented to (`outside_root`). A result never
/// carries an absolute path beyond that, because the root's own prefix names the user's home.
#[must_use]
pub fn shown_path(door: &Door, path: &str) -> String {
    crate::downloads_fs::rel_to_root(door, path).unwrap_or_else(|| path.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_state::dirs::Env;
    use std::collections::BTreeMap;

    struct Fake(BTreeMap<String, String>);

    impl Env for Fake {
        fn get(&self, name: &str) -> Option<String> {
            self.0.get(name).cloned()
        }
    }

    fn env(pairs: &[(&str, &str)]) -> Fake {
        Fake(pairs.iter().map(|(k, v)| ((*k).to_string(), (*v).to_string())).collect())
    }

    #[test]
    fn only_the_digit_one_turns_the_switch_on() {
        for (value, on) in [("1", true), ("0", false), ("", false), ("true", false), ("yes", false), (" 1", false), ("1 ", false), ("01", false), ("2", false), ("TRUE", false)] {
            assert_eq!(read(&env(&[(ENV, value)])).enabled, on, "{value:?}");
        }
        assert!(!read(&env(&[])).enabled, "unset is off");
    }

    #[test]
    fn a_cap_can_only_be_lowered_and_never_raised() {
        assert_eq!(lower_cap(None, 1800.0), 1800.0);
        assert_eq!(lower_cap(Some("60"), 1800.0), 60.0);
        assert_eq!(lower_cap(Some(" 60.5 "), 1800.0), 60.5);
        assert_eq!(lower_cap(Some("1e2"), 1800.0), 100.0);
        // above the ceiling is the ceiling, and so is everything that is not a finite number above zero
        for raw in ["1801", "1e9", "0", "-5", "nan", "inf", "-inf", "", "abc", "true", "1_0_"] {
            assert_eq!(lower_cap(Some(raw), 1800.0), 1800.0, "{raw:?}");
        }
        assert_eq!(lower_cap(Some("1_0"), 1800.0), 10.0, "an underscore between digits is a number to float()");
    }

    #[test]
    fn the_loaded_caps_are_the_environments_lower_bounds() {
        let low = read(&env(&[(WALL_CAP_ENV, "30"), (SPOOL_CAP_ENV, "1048576")]));
        assert_eq!((low.wall, low.spool), (30.0, 1_048_576));
        let high = read(&env(&[(WALL_CAP_ENV, "99999"), (SPOOL_CAP_ENV, "99999999999")]));
        assert_eq!((high.wall, high.spool), (WALL_CAP_S, SPOOL_CAP_BYTES));
    }

    #[test]
    fn every_answer_has_every_key_and_no_verdict() {
        let r = result(NO_TAKE, Some("s1"), Some("why"));
        let Value::Dict(items) = &r else { panic!("a dict") };
        let keys: Vec<&str> = items.iter().map(|(k, _)| k.as_str()).collect();
        let mut want: Vec<&str> = RESULT_KEYS.to_vec();
        want.extend(CAMERA_KEYS);
        assert_eq!(keys, want);
        assert_eq!(r.get("verdict"), Some(&Value::Null));
        assert_eq!(r.get("filmed"), Some(&Value::Bool(false)));
        assert_eq!(r.get("arm").and_then(Value::as_str), Some(NO_TAKE));
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("iris-live-take-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::canonicalize(&dir).unwrap()
    }

    #[test]
    fn a_default_film_goes_in_the_sessions_own_directory_at_the_first_free_number() {
        let root = scratch("default");
        let e = env(&[("IRIS_ARTIFACT_ROOT", root.to_str().unwrap())]);
        let door = Door::new(&e);
        let dir = root.join("s42");
        std::fs::create_dir_all(&dir).unwrap();
        let said = |r: Result<String, String>| r.unwrap().strip_prefix(root.to_str().unwrap()).unwrap().to_string();
        assert_eq!(said(default_out(&door, "s42", dir.to_str().unwrap())), "/s42/take-1.mp4");
        // an earlier take is a film, its prefix or either sidecar: each holds its number
        for (held, next) in [("take-1.mp4", 2), ("take-2.mp4.partial", 3), ("take-3.mp4.json", 4), ("take-4.mp4.lost.json", 5)] {
            std::fs::write(dir.join(held), b"x").unwrap();
            assert_eq!(said(default_out(&door, "s42", dir.to_str().unwrap())), format!("/s42/take-{next}.mp4"), "after {held}");
        }
        // a directory the artifact root does not hold is replaced by the same layout UNDER the root
        let elsewhere = scratch("default-elsewhere");
        assert_eq!(said(default_out(&door, "s42", elsewhere.to_str().unwrap())), "/s42/take-5.mp4");
        assert_eq!(said(default_out(&door, "s43", "")), "/s43/take-1.mp4");
        assert!(default_out(&door, "", "").unwrap_err().contains("this session has no id"));
        for k in 1..1000 {
            std::fs::write(dir.join(format!("take-{k}.mp4")), b"").ok();
        }
        assert_eq!(default_out(&door, "s42", dir.to_str().unwrap()).unwrap_err(), "the session's artifact directory holds 999 takes already: pass `out`");
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&elsewhere);
    }

    #[test]
    fn a_path_is_shown_relative_to_the_root_when_inside_it_and_as_given_when_it_is_not() {
        let root = scratch("shown");
        let e = env(&[("IRIS_ARTIFACT_ROOT", root.to_str().unwrap())]);
        let door = Door::new(&e);
        let inside = root.join("s1").join("take-1.mp4");
        std::fs::create_dir_all(inside.parent().unwrap()).unwrap();
        assert_eq!(shown_path(&door, inside.to_str().unwrap()), "s1/take-1.mp4");
        assert_eq!(shown_path(&door, "/nowhere/near/film.mp4"), "/nowhere/near/film.mp4");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn an_out_outside_the_root_needs_consent_and_a_relative_one_lands_in_the_root() {
        let root = scratch("check");
        let e = env(&[("IRIS_ARTIFACT_ROOT", root.to_str().unwrap()), ("HOME", "/nonexistent-home-for-the-test")]);
        let door = Door::new(&e);
        let (why, got) = check_out(&door, "demo/film.mp4", false);
        assert_eq!(why, None);
        assert_eq!(got.as_deref(), Some(root.join("demo/film.mp4").to_str().unwrap()));
        let outside = scratch("check-outside").join("film.mp4");
        let (why, got) = check_out(&door, outside.to_str().unwrap(), false);
        assert!(why.is_some() && got.is_none(), "an absolute path outside the root is refused without consent: {why:?}");
        let (why, got) = check_out(&door, outside.to_str().unwrap(), true);
        assert_eq!((why, got.as_deref()), (None, Some(outside.to_str().unwrap())));
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(outside.parent().unwrap());
    }
}
