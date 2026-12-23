//! `iris browser install` (SPEC D-6, P8-21): the one verb that downloads code, and only because a human typed it.
//!
//! An ADDITION to the contract (C-13): the frozen Python has no such verb, so its parser is not in the generated grammar and the
//! root's list of verbs stays the Python's own. The front answers `iris browser ...` before it consults the routing table.
//!
//! What it does is `iris_browser::install` with the pin for this platform: download over HTTPS, compare the SHA-256 compiled into
//! the binary, extract contained, rename into place. It refuses by name when it cannot do that safely (`refused:unsupported-platform`,
//! `refused:unverified-platform`, `refused:download-failed`, `refused:hash-mismatch`, `refused:bad-archive`,
//! `refused:install-failed`) and says `installed` or `already-installed` otherwise. After an install it runs the new binary with
//! `--version` (the same probe `iris doctor` runs) and reports it, because an unrunnable browser is not a success.
//!
//! A conformance build (`--features conformance`) also reads two variables a release build never does: `IRIS_BROWSER_PLATFORM`
//! (`<os>-<arch>`, to ask what another platform answers) and `IRIS_BROWSER_MIRROR` (a loopback `http://127.0.0.1:PORT` that stands in
//! for the official location, so a test serves an archive from this machine). Neither can change which hash is trusted: the SHA-256
//! is compiled in.

use std::ffi::OsString;

use iris_browser::discover;
use iris_browser::extract::Limits;
use iris_browser::fetch::{Fetch, Net};
use iris_browser::install::{self, Outcome};
use iris_browser::pin::{self, Target};
use iris_browser::probe;
use iris_state::dirs::{Platform, ProcessEnv};
use iris_state::json::dumps_indent2;
use iris_verdict::Value;

use crate::route::Answer;

/// The variable a conformance build reads for a platform to answer as.
pub const PLATFORM_VAR: &str = "IRIS_BROWSER_PLATFORM";
/// The variable a conformance build reads for a loopback mirror.
pub const MIRROR_VAR: &str = "IRIS_BROWSER_MIRROR";

const OFFICIAL: &str = "https://storage.googleapis.com/chrome-for-testing-public/";

const USAGE: &str = "usage: iris browser [-h] {install} ...\n";
const INSTALL_USAGE: &str = "usage: iris browser install [-h] [--json]\n";

fn text(args: &[OsString]) -> Option<Vec<&str>> {
    args.iter().map(|a| a.to_str()).collect()
}

fn usage_error(usage: &str, prog: &str, message: &str) -> Answer {
    Answer { stdout: String::new(), stderr: format!("{usage}{prog}: error: {message}\n"), code: 2 }
}

/// The answer to `iris browser ...`, or `None` when `args` is not that verb.
#[must_use]
pub fn intercept(args: &[OsString]) -> Option<Answer> {
    if args.first().and_then(|a| a.to_str()) != Some("browser") {
        return None;
    }
    let Some(words) = text(args) else {
        return Some(usage_error(USAGE, "iris browser", "an argument is not valid UTF-8"));
    };
    let rest = &words[1..];
    match rest.first().copied() {
        None => Some(Answer { stdout: String::new(), stderr: format!("{USAGE}iris browser: error: the following arguments are required: browser_cmd\n"), code: 2 }),
        Some("-h" | "--help") => Some(Answer {
            stdout: format!("{USAGE}\nthe one browser iris runs\n\npositional arguments:\n  {{install}}\n    install   download the one pinned browser for this platform, verify it against the SHA-256 compiled into iris, and install it\n\noptions:\n  -h, --help  show this help message and exit\n"),
            stderr: String::new(),
            code: 0,
        }),
        Some("install") => Some(install_verb(&rest[1..])),
        Some(other) => Some(usage_error(USAGE, "iris browser", &format!("argument browser_cmd: invalid choice: '{other}' (choose from 'install')"))),
    }
}

fn install_verb(rest: &[&str]) -> Answer {
    let mut json = false;
    let mut unknown: Vec<&str> = Vec::new();
    for a in rest {
        match *a {
            "-h" | "--help" => {
                return Answer {
                    stdout: format!("{INSTALL_USAGE}\noptions:\n  -h, --help  show this help message and exit\n  --json\n"),
                    stderr: String::new(),
                    code: 0,
                };
            }
            "--json" => json = true,
            other => unknown.push(other),
        }
    }
    if !unknown.is_empty() {
        return usage_error(INSTALL_USAGE, "iris browser install", &format!("unrecognized arguments: {}", unknown.join(" ")));
    }
    run(json)
}

/// The platform to answer for: this build's own, unless a CONFORMANCE build is told another one. A release build ignores the variable
/// whatever it holds (a test pins it).
fn target_with(conformance: bool, var: Option<&str>) -> Target {
    if conformance {
        if let Some(t) = var.and_then(Target::parse) {
            return t;
        }
    }
    Target::current()
}

/// The mirror a CONFORMANCE build was given, and never one a release build was.
fn mirror_with(conformance: bool, var: Option<String>) -> Option<String> {
    if conformance { var.map(|m| m.trim_end_matches('/').to_string()) } else { None }
}

fn target() -> Target {
    target_with(crate::CONFORMANCE_BUILD, std::env::var(PLATFORM_VAR).ok().as_deref())
}

fn fetcher() -> (Box<dyn Fetch>, Option<String>) {
    match mirror_with(crate::CONFORMANCE_BUILD, std::env::var(MIRROR_VAR).ok()) {
        Some(m) => (Box::new(Net::new().allow_plain_loopback()), Some(m)),
        None => (Box::new(Net::new()), None),
    }
}

/// Rewrites the official location to the mirror, when there is one.
struct Mirrored {
    inner: Box<dyn Fetch>,
    mirror: Option<String>,
}

impl Fetch for Mirrored {
    fn get(&self, url: &str, expected_len: u64, sink: &mut dyn std::io::Write) -> Result<u64, iris_browser::fetch::FetchError> {
        match (&self.mirror, url.strip_prefix(OFFICIAL)) {
            (Some(m), Some(path)) => self.inner.get(&format!("{m}/{path}"), expected_len, sink),
            _ => self.inner.get(url, expected_len, sink),
        }
    }
}

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

fn refusal(state: &str, cause: Option<&str>, reason: &str, platform: &str) -> Value {
    Value::dict(vec![
        ("state".to_string(), s(state)),
        ("arm".to_string(), s(state)),
        ("reason".to_string(), s(reason)),
        ("cause".to_string(), cause.map_or(Value::Null, s)),
        ("ok".to_string(), Value::Bool(false)),
        ("platform".to_string(), s(platform)),
        ("version".to_string(), s(pin::CHROME_VERSION)),
        ("path".to_string(), Value::Null),
        ("probe".to_string(), Value::Null),
    ])
}

fn render(payload: &Value, as_json: bool) -> String {
    if as_json {
        return format!("{}\n", dumps_indent2(payload));
    }
    let Value::Dict(items) = payload else { return String::new() };
    let mut out = String::new();
    for (k, v) in items {
        let shown = match v {
            Value::Str(x) => x.clone(),
            other => iris_verdict::numeric::py_repr(other).unwrap_or_default(),
        };
        out.push_str(&format!("{k:<16} {shown}\n"));
    }
    out
}

fn finish(payload: Value, as_json: bool) -> Answer {
    let ok = matches!(payload.get("ok"), Some(Value::Bool(true)));
    Answer { stdout: render(&payload, as_json), stderr: String::new(), code: i32::from(!ok) }
}

/// Run the install for this process's platform and environment.
fn run(as_json: bool) -> Answer {
    let tgt = target();
    let build = match pin::build_for(tgt) {
        Ok(b) => b,
        Err(r) => return finish(refusal(r.state, None, &r.reason, &tgt.name()), as_json),
    };
    let env = ProcessEnv;
    let platform = Platform::current();
    let root = match discover::install_root(platform, &env) {
        Ok(r) => r,
        Err(e) => {
            return finish(
                refusal(install::INSTALL_FAILED, Some("root"), &format!("there is no directory to install into ({e:?}): set HOME or XDG_DATA_HOME"), build.platform),
                as_json,
            );
        }
    };
    let (inner, mirror) = fetcher();
    let outcome: Outcome = install::install(&root, pin::CHROME_VERSION, build, &Mirrored { inner, mirror }, &Limits::default());
    if !outcome.ok() {
        return finish(refusal(outcome.state, outcome.cause.as_deref(), &outcome.reason, build.platform), as_json);
    }
    // an installed browser that does not run is not a success: run it with --version, as doctor does
    let binary = outcome.binary.clone().unwrap_or_default();
    let probed = probe::probe_shell(binary.as_os_str(), probe::TIMEOUT, None);
    let ok = probed.state == "ok";
    let probe_value = Value::dict(vec![
        ("state".to_string(), s(probed.state)),
        ("exit_status".to_string(), probed.exit_status.map_or(Value::Null, |c| Value::Int(i64::from(c)))),
        ("version".to_string(), probed.version.clone().map_or(Value::Null, Value::Str)),
        ("error".to_string(), probed.error.clone().map_or(Value::Null, Value::Str)),
    ]);
    let path_text = binary.to_string_lossy().into_owned();
    let reason = if ok {
        // honest about what it does not do yet: the verbs are still Python, and `paths.py` does not look here
        format!("{}; iris doctor and the browser verbs do not use it yet (they follow IRIS_CHROME, then Playwright's cache): set IRIS_CHROME={path_text} to use it now", outcome.reason)
    } else { format!("{}; but it will not run: {}", outcome.reason, probed.error.clone().unwrap_or_default()) };
    finish(
        Value::dict(vec![
            ("state".to_string(), s(outcome.state)),
            ("arm".to_string(), s(outcome.state)),
            ("reason".to_string(), Value::Str(reason)),
            ("cause".to_string(), Value::Null),
            ("ok".to_string(), Value::Bool(ok)),
            ("platform".to_string(), s(build.platform)),
            ("version".to_string(), s(pin::CHROME_VERSION)),
            ("path".to_string(), Value::Str(binary.to_string_lossy().into_owned())),
            ("probe".to_string(), probe_value),
        ]),
        as_json,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    #[test]
    fn only_the_browser_verb_is_intercepted() {
        assert!(intercept(&os(&["doctor"])).is_none());
        assert!(intercept(&os(&[])).is_none());
        assert!(intercept(&os(&["shoot", "browser"])).is_none());
    }

    #[test]
    fn a_bad_subverb_or_flag_is_a_usage_error_with_exit_2() {
        for argv in [&["browser"][..], &["browser", "bogus"], &["browser", "install", "--bogus"], &["browser", "install", "extra"]] {
            let a = intercept(&os(argv)).unwrap();
            assert_eq!((a.code, a.stdout.as_str()), (2, ""), "{argv:?}");
            assert!(a.stderr.starts_with("usage: iris browser"), "{}", a.stderr);
        }
    }

    #[test]
    fn a_release_build_ignores_the_platform_and_the_mirror_variables() {
        let here = Target::current();
        let other = Target::parse("win-arm64").unwrap();
        assert_eq!(target_with(false, Some("win-arm64")), here, "a release build answers for the platform it is");
        assert_eq!(target_with(true, Some("win-arm64")), other, "a conformance build is told");
        assert_eq!(target_with(true, Some("not-a-platform")), here);
        assert_eq!(mirror_with(false, Some("http://127.0.0.1:1".into())), None, "a release build never reads a mirror");
        assert_eq!(mirror_with(true, Some("http://127.0.0.1:1/".into())), Some("http://127.0.0.1:1".to_string()));
    }

    #[test]
    fn help_is_exit_zero_and_downloads_nothing() {
        let a = intercept(&os(&["browser", "install", "--help"])).unwrap();
        assert_eq!(a.code, 0);
        assert!(a.stdout.contains("usage: iris browser install"));
    }
}
