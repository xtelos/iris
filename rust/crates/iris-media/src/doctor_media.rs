//! `iris doctor --media` (P8-48 stage 3): what can this box do with media, measured and never assumed. A port of the frozen `iris/doctor_media.py` whole: `browser_check`, `media_report` and `render`.
//!
//! **Why it is not `iris_doctor`.** The MCP tool keeps its `readOnlyHint` only because its probe writes nothing and leaves nothing running. Whether WebCodecs exists, and which codecs
//! `VideoEncoder` and `MediaRecorder` accept, can only be read by LAUNCHING the browser, which writes a user-data-dir. So this is a CLI flag the MCP schema does not carry, and nothing under `iris`'s
//! `mcp/` names this crate (`rust/crates/iris/tests/vendor_scope.rs` and `dependency_graph.rs` hold it).
//!
//! **The launch is a scratch target.** A `file:` page iris wrote into its own throwaway `iris-media-` profile directory, because WebCodecs is a SECURE-CONTEXT API and `about:blank` is not one
//! (measured: `isSecureContext` false, `VideoEncoder` undefined, on the same Chrome that answers true for a `file:` page). It is never a page under test and no verdict reads it. The directory is
//! removed on every path: the browser first, then its slot, then the directory (the order of [`ScratchBrowser`]'s fields).
//!
//! **D-20 (part 1): the scratch browser is network-blackholed.** The frozen Python launches it with no resolver rule; this one shares the cut's `--host-resolver-rules=MAP * ~NOTFOUND` (the page
//! is static and makes no request, so no result key shows it: an intended difference in `conformance/ALLOWED-DIFFERENCES.md`).
//!
//! **What is claimed.** A claim the check could not make is `null`, never `false`: a browser that could not launch has not shown that WebCodecs is absent. BOTH guards of the Python stay: the page
//! must COMMIT as a `file:` document before it is read (an `about:blank` that answered would say `webcodecs: false`, "absent" from a page that could not have said "present"), and the ANSWER must come
//! from a `file:` href in a secure context. Anything else is `unchecked` with every claim `null`. ffmpeg is reported beside it as OPTIONAL, by capability; its absence is never an error here, and the
//! exit status is a claim about the BROWSER check having run.
//!
//! The browser is checked FIRST and ffmpeg's detection after it (the frozen order: the browser's own pipes must be the first descriptors opened).
//!
//! **The text of a browser failure is the Python's** (P8-48 review, MED-2): `the browser could not be driven (BrowserError: browser closed the pipe)`, class and message, from `PassError::Driven`'s
//! message (`cut/chrome.rs`: `python_text_of_cdp`, `launch_error`). Equal to the Python's for a pipe that closed, a binary that is gone and a call Chrome answered with an error; a timeout
//! carries the Python's words with this port's CDP call id (each side counts the calls it made), a spawn that failed carries the OS's words, and a temporary directory that cannot be made is that same
//! sentence where the Python lets the exception reach `media_report`'s catch-all (`FileNotFoundError: ...`): each is listed in `conformance/ALLOWED-DIFFERENCES.md`.

use std::path::Path;
use std::time::{Duration, Instant};

use iris_state::dirs::{Env, Platform};
use iris_verdict::Value;

use crate::cut::chrome::{PassError, ScratchBrowser, ScratchSpec, World};
use crate::cut::util::printable;
use crate::ffmpeg::detect as ffdetect;
use crate::ffmpeg::Use;

/// `tempfile.mkdtemp(prefix="iris-media-")`: what the profile directory of this check's browser is called.
pub const PROFILE_PREFIX: &str = "iris-media-";
/// `_SCRATCH_PAGE`.
pub const SCRATCH_PAGE: &str = "<!doctype html><title>iris media check</title>";
/// `browser_check`'s default `timeout` (seconds): the bound of every call and of the wait for the page to commit.
pub const CHECK_TIMEOUT_S: f64 = 20.0;
/// The command the absent-browser sentence names (SPEC C-21 and D-6; the Python says `npx playwright install chromium`).
pub const INSTALL_COMMAND: &str = "iris browser install";

/// What `VideoEncoder.isConfigSupported` is asked, with the plain name a person reads (`ENCODER_CODECS`).
pub const ENCODER_CODECS: [(&str, &str); 4] =
    [("avc1.42001f", "H.264 baseline 3.1"), ("avc1.640028", "H.264 high 4.0"), ("vp8", "VP8"), ("vp09.00.10.08", "VP9 profile 0")];

/// What `MediaRecorder.isTypeSupported` is asked (`RECORDER_TYPES`).
pub const RECORDER_TYPES: [(&str, &str); 4] = [
    ("video/mp4;codecs=avc1.42001f", "mp4, H.264 baseline"),
    ("video/mp4;codecs=avc1.640028", "mp4, H.264 high"),
    ("video/webm;codecs=vp8", "webm, VP8"),
    ("video/webm;codecs=vp9", "webm, VP9"),
];

/// `_PROBE_JS` (`%(codecs)s` and `%(types)s` are the two JSON lists), pinned by `iris-js/assets/MANIFEST.json` (C-12).
const PROBE_JS: &str = include_str!("../../iris-js/assets/doctor_media/PROBE_JS.js");
/// `String(location.protocol)`.
const PROTOCOL_JS: &str = include_str!("../../iris-js/assets/doctor_media/browser_check.js");

/// What `paths.probe_shell` said of the browser that was found, as far as this check reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probed {
    /// `ok`, `will-not-run` or `unprobed`.
    pub state: String,
    pub version: Option<String>,
    pub error: Option<String>,
}

/// What the front found before this crate is asked anything (it owns the browser discovery and the probe; this crate names neither).
#[derive(Clone)]
pub enum Shell<'a> {
    /// `paths.chrome_shell()` is `None`. `refused` is the one reason a discovery that found an installed browser it will not run gives (the Python has no such case).
    Absent { refused: Option<&'a str> },
    /// A browser was found and probed. `recheck` is asked again once a browser slot is held ([`World::recheck`]).
    Found { exe: &'a Path, probe: Probed, recheck: &'a dyn Fn() -> Result<(), String> },
}

/// What a test can change about one check. The front never sets any of it: [`Options::default`] is the Python's own call.
#[derive(Clone, Debug)]
pub struct Options<'a> {
    /// `browser_check(timeout=...)`.
    pub timeout_s: f64,
    /// A page script instead of `_PROBE_JS` (the Python's tests patch the module attribute).
    pub probe_js: Option<&'a str>,
    /// A url to load instead of the scratch `file:` page (the Python's tests patch `Path.as_uri`).
    pub page_url: Option<&'a str>,
}

impl Default for Options<'_> {
    fn default() -> Self {
        Options { timeout_s: CHECK_TIMEOUT_S, probe_js: None, page_url: None }
    }
}

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

/// `_unchecked(state, error, version=None)`: every claim `null`.
fn unchecked(state: &str, error: &str, version: Option<&str>) -> Value {
    Value::Dict(vec![
        ("state".to_string(), s(state)),
        ("error".to_string(), s(error)),
        ("chrome_version".to_string(), version.map_or(Value::Null, s)),
        ("secure_context".to_string(), Value::Null),
        ("webcodecs".to_string(), Value::Null),
        ("media_recorder_present".to_string(), Value::Null),
        ("video_encoder".to_string(), Value::Null),
        ("media_recorder".to_string(), Value::Null),
    ])
}

/// `json.dumps([...])` of a list of plain strings (the default separators).
fn json_list(names: impl Iterator<Item = &'static str>) -> String {
    format!("[{}]", names.map(iris_ritual::pagejs::json_str).collect::<Vec<_>>().join(", "))
}

/// `_PROBE_JS % {"codecs": ..., "types": ...}`.
fn probe_script(template: &str) -> String {
    template.replace("%(codecs)s", &json_list(ENCODER_CODECS.iter().map(|(c, _)| *c))).replace("%(types)s", &json_list(RECORDER_TYPES.iter().map(|(t, _)| *t)))
}

/// What a pass error says as an `unchecked` answer: the pool's own state for a refusal of a slot, and the class for a browser that could not be driven.
fn from_pass_error(e: &PassError, version: &str) -> Value {
    match e {
        PassError::NotStarted { state, reason } => unchecked(state, &printable(reason, 300), Some(version)),
        // `"the browser could not be driven (%s: %s)" % (type(exc).__name__, text.printable(str(exc), 200))`
        PassError::Driven(class, message) => unchecked("unchecked", &format!("the browser could not be driven ({class}: {})", printable(message.as_deref().unwrap_or(""), 200)), Some(version)),
        PassError::Failed(_) => unchecked("unchecked", "the scratch page threw while it was read", Some(version)),
    }
}

/// Python's `bool(x)` of a JSON value.
fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Int(i)) => *i != 0,
        Some(Value::BigInt(_)) => true,
        Some(Value::Float(f)) => *f != 0.0,
        Some(Value::Str(x)) => !x.is_empty(),
        Some(Value::List(l)) => !l.is_empty(),
        Some(Value::Dict(d)) => !d.is_empty(),
    }
}

/// The scratch page's reading: the poll for a `file:` commit, then the one read. Err is the finished `unchecked` answer.
fn read_scratch(sb: &ScratchBrowser, opts: &Options<'_>, version: &str) -> Result<Value, Value> {
    let url = opts.page_url.unwrap_or_else(|| sb.page_uri());
    let target = sb.open_scratch_at(url).map_err(|e| from_pass_error(&e, version))?;
    // The document commits after the target exists: ask until it is the scratch page.
    let deadline = Instant::now() + Duration::from_secs_f64(opts.timeout_s.max(0.0));
    let mut committed = false;
    while Instant::now() < deadline {
        match target.eval(PROTOCOL_JS, false, opts.timeout_s, false) {
            Ok(Value::Str(p)) if p == "file:" => {
                committed = true;
                break;
            }
            // anything else, an exception included, is "not yet" (the frozen loop reads `result.value` and asks again)
            Ok(_) | Err(PassError::Failed(_)) => {}
            Err(e) => return Err(from_pass_error(&e, version)),
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    if !committed {
        // NEVER READ WHATEVER DOCUMENT IS THERE: an `about:blank` answers `webcodecs: false` (not a secure context), and "absent" from a page that could not have said "present" is a false claim about
        // the browser, with exit 0 (P7-41 review, MED-1).
        return Err(unchecked("unchecked", &format!("the scratch page did not load as a file page within {}s, so WebCodecs was not read", opts.timeout_s), Some(version)));
    }
    let js = probe_script(opts.probe_js.unwrap_or(PROBE_JS));
    match target.eval(&js, true, opts.timeout_s, false) {
        Ok(raw) => Ok(raw),
        Err(PassError::Failed(_)) => Err(unchecked("unchecked", "the scratch page threw while it was read", Some(version))),
        Err(e) => Err(from_pass_error(&e, version)),
    }
}

/// What the page answered, judged: the answer must come from the scratch page and from a secure context.
fn judge(raw: &Value, version: &str) -> Value {
    let unreadable = || unchecked("unchecked", "the scratch page returned an unreadable answer", Some(version));
    let Value::Str(text) = raw else { return unreadable() };
    let Ok(doc @ Value::Dict(_)) = iris_state::json::loads_probe(text.as_bytes()) else { return unreadable() };
    // THE ANSWER MUST COME FROM THE SCRATCH PAGE AND FROM A SECURE CONTEXT. The page can have been navigated between the wait and the read, and WebCodecs is secure-context only, so a reading from
    // anywhere else is not "absent", it is not a reading. (The page's own href is never put in the sentence: it is page text, and the check needs only the fact.)
    let from_file_page = matches!(doc.get("href"), Some(Value::Str(h)) if h.starts_with("file:"));
    if !from_file_page || doc.get("secure") != Some(&Value::Bool(true)) {
        return unchecked("unchecked", "the scratch page answered from a document that is not a secure file page, so WebCodecs was not read", Some(version));
    }
    // `doc.get("encoder", {}).get(c)`: a table that is not a dict is not an answer (the Python raises an AttributeError there and says it in the catch-all's words)
    let table = |key: &str, names: &[&str]| -> Option<Value> {
        let rows: &[(String, Value)] = match doc.get(key) {
            None => &[],
            Some(Value::Dict(d)) => d,
            Some(_) => return None,
        };
        Some(Value::Dict(names.iter().map(|n| ((*n).to_string(), rows.iter().find(|(k, _)| k == n).map_or(Value::Null, |(_, v)| v.clone()))).collect()))
    };
    let encoder_names: Vec<&str> = ENCODER_CODECS.iter().map(|(c, _)| *c).collect();
    let recorder_names: Vec<&str> = RECORDER_TYPES.iter().map(|(t, _)| *t).collect();
    let (Some(video_encoder), Some(media_recorder)) = (table("encoder", &encoder_names), table("types", &recorder_names)) else { return unreadable() };
    Value::Dict(vec![
        ("state".to_string(), s("ok")),
        ("error".to_string(), Value::Null),
        ("chrome_version".to_string(), s(version)),
        ("secure_context".to_string(), Value::Bool(true)),
        ("webcodecs".to_string(), Value::Bool(truthy(doc.get("webcodecs")))),
        ("media_recorder_present".to_string(), Value::Bool(truthy(doc.get("recorder")))),
        ("video_encoder".to_string(), video_encoder),
        ("media_recorder".to_string(), media_recorder),
    ])
}

/// The browser half: `{state, error, chrome_version, secure_context, webcodecs, ...}`.
///
/// `state` is `ok`, `absent` (no chrome-headless-shell), `will-not-run` (it is there and exec fails), `refused:*` (the box-wide slot pool refused a browser) or `unchecked` (the launch or the reads
/// failed). Anything but `ok` leaves every claim `null`. The browser, its slot and its profile directory are gone on every path, before this returns.
#[must_use]
pub fn browser_check(env: &dyn Env, platform: Platform, shell: &Shell<'_>, opts: &Options<'_>) -> Value {
    let (exe, probe, recheck) = match shell {
        Shell::Absent { refused: None } => {
            return unchecked("absent", &format!("chrome-headless-shell is not installed (run: {INSTALL_COMMAND}), so WebCodecs could not be checked"), None);
        }
        Shell::Absent { refused: Some(why) } => return unchecked("absent", &format!("{}, so WebCodecs could not be checked", printable(why, 300)), None),
        Shell::Found { exe, probe, recheck } => (*exe, probe, *recheck),
    };
    if probe.state != "ok" {
        let state = if probe.state == "will-not-run" { "will-not-run" } else { "unchecked" };
        return unchecked(state, &printable(probe.error.as_deref().unwrap_or("None"), 300), None);
    }
    let version = probe.version.as_deref().unwrap_or("None");
    let world = World { env, platform, exe, recheck };
    let spec = ScratchSpec { prefix: PROFILE_PREFIX, page: SCRATCH_PAGE, call_timeout_s: opts.timeout_s };
    let sb = match ScratchBrowser::open_with(&world, &spec) {
        Ok(sb) => sb,
        Err(e) => return from_pass_error(&e, version),
    };
    let read = read_scratch(&sb, opts, version);
    // the browser, then its slot, then its profile directory: nothing of this check outlives the call
    drop(sb);
    match read {
        Ok(raw) => judge(&raw, version),
        Err(answer) => answer,
    }
}

/// `public(detect())`, the ffmpeg half.
fn ffmpeg_half(env: &dyn Env) -> Value {
    ffdetect::public(&ffdetect::detect(env, false))
}

/// The whole `iris doctor --media` payload `{ok, note, browser, ffmpeg}`. The browser FIRST and ffmpeg's detection after it.
#[must_use]
pub fn media_report(env: &dyn Env, platform: Platform, shell: &Shell<'_>, opts: &Options<'_>) -> Value {
    let check = browser_check(env, platform, shell, opts);
    let found = ffmpeg_half(env);
    let state = check.get("state").and_then(Value::as_str).unwrap_or("");
    let ok = state == "ok";
    let mut note = if ok {
        let mut n = "the browser media check ran".to_string();
        if !truthy(check.get("webcodecs")) {
            n.push_str("; WebCodecs is NOT present in this browser");
        }
        n
    } else {
        let error = check.get("error").and_then(Value::as_str).filter(|e| !e.is_empty()).unwrap_or(state);
        format!("the browser media check could not run: {error}")
    };
    let caps = found.get("capabilities");
    let can = |u: Use| truthy(caps.and_then(|c| c.get(u.name())));
    let available = truthy(found.get("available"));
    if available && Use::ALL.iter().any(|u| can(*u)) {
        let names: Vec<&str> = Use::ALL.iter().filter(|u| can(**u)).map(|u| u.name()).collect();
        note.push_str(&format!("; ffmpeg (optional) is usable for: {}", names.join(", ")));
    } else if available {
        let path = found.get("path").and_then(Value::as_str).unwrap_or("");
        note.push_str(&format!("; ffmpeg (optional) is present at {} but cannot do any use, so post-production verbs will refuse", printable(path, 200)));
    } else {
        note.push_str("; ffmpeg is optional and absent, so post-production verbs will refuse by name");
    }
    Value::Dict(vec![("ok".to_string(), Value::Bool(ok)), ("note".to_string(), s(&note)), ("browser".to_string(), check), ("ffmpeg".to_string(), found)])
}

/// `yn`: `unknown` for a claim that was not made, else `yes` or `NO`.
fn yn(v: Option<&Value>) -> &'static str {
    match v {
        None | Some(Value::Null) => "unknown",
        Some(x) if truthy(Some(x)) => "yes",
        Some(_) => "NO",
    }
}

fn str_of(v: Option<&Value>) -> Option<&str> {
    v.and_then(Value::as_str).filter(|x| !x.is_empty())
}

/// `render(report)`: the human lines. Every value is escaped where it is printed.
#[must_use]
pub fn render(report: &Value) -> Vec<String> {
    let none = Value::Null;
    let b = report.get("browser").unwrap_or(&none);
    let f = report.get("ffmpeg").unwrap_or(&none);
    let state = b.get("state").and_then(Value::as_str).unwrap_or("");
    let mut lines = Vec::new();
    lines.push(match str_of(b.get("chrome_version")) {
        Some(v) => format!("browser          {state} ({})", printable(v, 120)),
        None => format!("browser          {state}"),
    });
    if let Some(error) = str_of(b.get("error")) {
        lines.push(format!("  why            {}", printable(error, 300)));
    }
    let secure = if state == "ok" { format!(" (secure context: {})", yn(b.get("secure_context"))) } else { String::new() };
    lines.push(format!("webcodecs        {}{secure}", yn(b.get("webcodecs"))));
    lines.push(format!("media recorder   {}", yn(b.get("media_recorder_present"))));
    if let Some(table @ Value::Dict(_)) = b.get("video_encoder") {
        for (codec, label) in ENCODER_CODECS {
            lines.push(format!("  VideoEncoder   {codec:<16} {label:<20} {}", yn(table.get(codec))));
        }
    }
    if let Some(table @ Value::Dict(_)) = b.get("media_recorder") {
        for (kind, label) in RECORDER_TYPES {
            lines.push(format!("  MediaRecorder  {kind:<30} {label:<22} {}", yn(table.get(kind))));
        }
    }
    if truthy(f.get("available")) {
        lines.push(format!("ffmpeg           optional: {} at {}", printable(str_of(f.get("version")).unwrap_or("?"), 80), printable(str_of(f.get("path")).unwrap_or(""), 200)));
        for use_ in Use::ALL {
            let lacks = match f.get("missing").and_then(|m| m.get(use_.name())) {
                Some(Value::List(parts)) if !parts.is_empty() => {
                    let joined: Vec<&str> = parts.iter().filter_map(Value::as_str).collect();
                    format!("  (lacks: {})", joined.join("; "))
                }
                _ => String::new(),
            };
            lines.push(format!("  {:<14} {}{lacks}", use_.name(), yn(f.get("capabilities").and_then(|c| c.get(use_.name())))));
        }
    } else {
        lines.push(format!("ffmpeg           optional, absent ({})", printable(str_of(f.get("reason")).unwrap_or(""), 300)));
    }
    lines.push(format!("ok               {}", if truthy(report.get("ok")) { "yes" } else { "no" }));
    lines.push(format!("note             {}", printable(report.get("note").and_then(Value::as_str).unwrap_or(""), 600)));
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_probe_script_names_the_codecs_the_way_json_dumps_does() {
        let js = probe_script(PROBE_JS);
        assert!(js.contains(r#"["avc1.42001f", "avc1.640028", "vp8", "vp09.00.10.08"]"#), "{js}");
        assert!(js.contains(r#"["video/mp4;codecs=avc1.42001f", "video/mp4;codecs=avc1.640028", "video/webm;codecs=vp8", "video/webm;codecs=vp9"]"#));
        assert!(!js.contains("%("), "every placeholder is filled");
    }

    #[test]
    fn an_unchecked_answer_has_the_pythons_keys_in_the_pythons_order_and_no_claim() {
        let v = unchecked("unchecked", "why", Some("Chrome 1"));
        let Value::Dict(items) = &v else { panic!() };
        let keys: Vec<&str> = items.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, ["state", "error", "chrome_version", "secure_context", "webcodecs", "media_recorder_present", "video_encoder", "media_recorder"]);
        assert!(items[3..].iter().all(|(_, x)| *x == Value::Null), "an unchecked claim is never false");
    }

    fn page_answer(body: &str) -> Value {
        Value::Str(body.to_string())
    }

    #[test]
    fn an_answer_that_is_not_a_secure_file_page_is_unchecked_and_never_false() {
        for body in [
            r#"{"href": "file:///x.html", "secure": false, "webcodecs": false, "recorder": true, "encoder": {}, "types": {}}"#,
            r#"{"href": "about:blank", "secure": true, "webcodecs": false, "recorder": true, "encoder": {}, "types": {}}"#,
            r#"{"href": 5, "secure": true, "webcodecs": true, "encoder": {}, "types": {}}"#,
            r#"{"secure": true, "webcodecs": true, "encoder": {}, "types": {}}"#,
            r#"{"href": "file:///x.html", "secure": 1, "webcodecs": true, "encoder": {}, "types": {}}"#,
        ] {
            let got = judge(&page_answer(body), "Chrome 1");
            assert_eq!(got.get("state").and_then(Value::as_str), Some("unchecked"), "{body}");
            assert_eq!(got.get("webcodecs"), Some(&Value::Null), "{body}");
            assert_eq!(got.get("secure_context"), Some(&Value::Null), "{body}");
            assert_eq!(got.get("error").and_then(Value::as_str), Some("the scratch page answered from a document that is not a secure file page, so WebCodecs was not read"));
        }
    }

    #[test]
    fn an_answer_that_is_not_json_or_not_an_object_is_unreadable() {
        for raw in [Value::Null, Value::Int(3), Value::Str("not json".into()), Value::Str("[1]".into()), Value::Str("\"x\"".into()), Value::Str(r#"{"href": "file:///x", "secure": true, "encoder": null}"#.into())] {
            let got = judge(&raw, "Chrome 1");
            assert_eq!(got.get("error").and_then(Value::as_str), Some("the scratch page returned an unreadable answer"), "{raw:?}");
            assert_eq!(got.get("webcodecs"), Some(&Value::Null));
        }
    }

    #[test]
    fn a_secure_file_answer_is_read_through_the_closed_tables() {
        let body = r#"{"href": "file:///x.html", "secure": true, "webcodecs": true, "recorder": false, "encoder": {"vp8": true, "avc1.640028": false, "extra": true}, "types": {"video/webm;codecs=vp9": null}}"#;
        let got = judge(&page_answer(body), "Chrome 1");
        assert_eq!(got.get("state").and_then(Value::as_str), Some("ok"));
        assert_eq!(got.get("webcodecs"), Some(&Value::Bool(true)));
        assert_eq!(got.get("media_recorder_present"), Some(&Value::Bool(false)));
        let enc = got.get("video_encoder").unwrap();
        assert_eq!(enc.get("vp8"), Some(&Value::Bool(true)));
        assert_eq!(enc.get("avc1.640028"), Some(&Value::Bool(false)));
        assert_eq!(enc.get("avc1.42001f"), Some(&Value::Null), "a codec the page did not name is unknown, not false");
        assert_eq!(enc.get("extra"), None, "only the closed list is reported");
        assert_eq!(got.get("media_recorder").unwrap().get("video/webm;codecs=vp9"), Some(&Value::Null));
    }

    #[test]
    fn a_probe_that_did_not_run_is_will_not_run_or_unchecked_with_no_version() {
        let env = iris_state::dirs::ProcessEnv;
        let exe = Path::new("/nonexistent");
        for (state, want) in [("will-not-run", "will-not-run"), ("unprobed", "unchecked"), ("anything else", "unchecked")] {
            let probe = Probed { state: state.to_string(), version: Some("v".into()), error: Some("it said\u{7} no".into()) };
            let got = browser_check(&env, Platform::current(), &Shell::Found { exe, probe, recheck: &|| Ok(()) }, &Options::default());
            assert_eq!(got.get("state").and_then(Value::as_str), Some(want));
            assert_eq!(got.get("chrome_version"), Some(&Value::Null));
            assert_eq!(got.get("error").and_then(Value::as_str), Some("it said\\x07 no"), "the probe's text is escaped");
        }
    }

    #[test]
    fn the_absent_sentence_names_the_install_command_and_claims_nothing() {
        let env = iris_state::dirs::ProcessEnv;
        let got = browser_check(&env, Platform::current(), &Shell::Absent { refused: None }, &Options::default());
        assert_eq!(got.get("state").and_then(Value::as_str), Some("absent"));
        assert_eq!(got.get("error").and_then(Value::as_str), Some("chrome-headless-shell is not installed (run: iris browser install), so WebCodecs could not be checked"));
        assert_eq!(got.get("webcodecs"), Some(&Value::Null));
    }

    #[test]
    fn the_human_form_of_an_unchecked_browser_says_unknown_never_no() {
        let v = unchecked("absent", "gone", None);
        let report = Value::Dict(vec![
            ("ok".into(), Value::Bool(false)),
            ("note".into(), s("n")),
            ("browser".into(), v),
            (
                "ffmpeg".into(),
                Value::Dict(vec![("available".into(), Value::Bool(false)), ("reason".into(), s("no ffmpeg"))]),
            ),
        ]);
        let lines = render(&report);
        assert_eq!(
            lines,
            ["browser          absent", "  why            gone", "webcodecs        unknown", "media recorder   unknown", "ffmpeg           optional, absent (no ffmpeg)", "ok               no", "note             n"]
        );
    }
}
