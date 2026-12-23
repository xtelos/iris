//! `cut.run` / `cut._run` up to the browser (P8-47 stage 2): every answer `iris cut` gives BEFORE a browser exists.
//!
//! The frozen `_run` judges the request in a fixed order and never raises past `run`: the GIF flags (and, with `--gif`, a re-hash of the vendored encoder), the audio flags, the aspect and
//! cursor style, the output name, the take, its sidecar, the schema, the film's hash and box tree, the plan, the output paths (the one out-path door, then "already exists"), and the supplied
//! audio. [`judge`] is that sequence, in that order, with the Python's own sentences; whatever it returns is what the caller answers with. A request that passes all of it is [`Ready`]: what
//! happens next (the browser, the pass, the sidecar) is [`super::run`] and [`super::finish`].
//!
//! `--audio FILE --audio-normalize` is decided here too (P8-48 stage 4, `_prepare_audio`): the file is judged, `loudnorm` runs on it through [`crate::ffmpeg`] (the one module that runs the tool) into a
//! private `iris-cut-audio-` directory, the input's hash must be the same on the adapter's read as on this one's, the NORMALISED file is judged again by the same door, and the directory is gone on
//! every exit. An environment this build cannot name as text (a working directory, a temporary directory or an artifact root that is not UTF-8, no install tree for the vendored encoder) is a named
//! refusal and never a hand-over (P8-48c stage 4, D-21b): the Python carries the bytes, so the refusal is stricter than it and is listed as an intended difference.

use std::io::Read as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

use iris_proc::profile::ProfileDir;
use iris_state::dirs::{self, Env, TempDirError};
use iris_state::outpath::Door;
use iris_verdict::Value;

use super::args::{check_audio_args, check_gif_args, gif_frame_count};
use super::consts::{ASPECTS, AUDIO_WORK_PREFIX, GIF_FRAMES_MAX, KEPT_MIN_S, MAX_TRIMS};
use super::plan::{plan, Plan, PlanOptions};
use super::trim::{idle_account, idle_spans};
use super::util::{d, num, printable};
use super::vendor::load_gifenc;
/// What a re-hash of the encoder returns, re-exported here so the one module that may name the encoder's loader is the only one that does (`tests/vendor_scope.rs`); the sidecar writer takes it from here.
pub use super::vendor::Loaded;
use super::{check_cursor_style, CutRefused};
use crate::audio_in::{self, AudioError, Judged};
use crate::ffmpeg::detect::Located;
use crate::ffmpeg::pipeline::{self, Request};
use crate::ffmpeg::{Bounds, Use};
use crate::pyos;

/// `MAX_TAKE_BYTES`: the largest take iris cuts.
pub const MAX_TAKE_BYTES: u64 = 256 * 1024 * 1024;
/// `MAX_SIDECAR_BYTES`: the largest sidecar iris reads.
pub const MAX_SIDECAR_BYTES: u64 = 64 * 1024 * 1024;
/// The most containers deep a sidecar may nest before the frozen `json.loads` hits the interpreter's recursion limit when called from `iris cut`: measured through `bin/iris cut` on this box (989
/// nested containers load, 990 are `the sidecar is not readable JSON`); `tests/front_judge.rs` holds the two edges.
pub const SIDECAR_JSON_DEPTH: usize = 989;

/// Every flag and value of `iris cut` as the parsed command line carries them (`cli.cmd_cut`'s namespace).
#[derive(Clone, Debug)]
pub struct Ask {
    pub take: String,
    pub out: String,
    pub aspect: String,
    pub timeline: Option<String>,
    pub outside_root: bool,
    pub cursor_style: Option<String>,
    pub zoom_fit: bool,
    pub audio: Option<String>,
    /// The `float` the parser made of `--audio-offset-ms`.
    pub audio_offset_ms: Option<f64>,
    pub audio_normalize: bool,
    pub gif: bool,
    /// The `int` the parser made of `--gif-fps` (an integer past `i64` is a `BigInt`).
    pub gif_fps: Option<Value>,
    pub gif_width: Option<Value>,
    pub ramps: bool,
    pub ramp_badge: bool,
    pub trim_idle: bool,
}

/// Why [`judge`] did not return a request ready for the browser.
#[derive(Clone, Debug, PartialEq)]
pub enum Stop {
    /// A named refusal: `run` returns `_result(state, reason)` (plus `detail` when it has one).
    Refused(CutRefused),
    /// An exception the frozen module would RAISE (its class name): `run` returns `unverified:cut-failed`.
    Failed(String),
}

impl From<CutRefused> for Stop {
    fn from(r: CutRefused) -> Stop {
        Stop::Refused(r)
    }
}

/// What a request that cleared every check before the browser carries on.
#[derive(Debug)]
pub struct Ready {
    pub plan: Plan,
    pub take_abs: String,
    pub take_bytes: u64,
    /// The take's SHA-256, as hashed now (equal to the sidecar's: a different one is `refused:take-mismatch` before this point).
    pub take_sha256: String,
    /// `mp4.read` of the take: the box tree the pass counts frames against.
    pub take_info: iris_ritual::mp4::Film,
    pub sidecar_path: String,
    pub sidecar: Value,
    pub sidecar_sha256: String,
    /// `--trim-idle`'s account (`idle_account`), with `removed_rows` and `removed_seconds` filled from the plan.
    pub idle_trim: Option<Value>,
    /// `check_gif_args`'s `{fps, width, delay_cs, fps_effective}` and the encoder, re-hashed now.
    pub gif: Option<(Value, Loaded)>,
    pub audio: Option<AudioFacts>,
}

/// `_prepare_audio`'s facts: what the pass and the sidecar are made from.
#[derive(Debug)]
pub struct AudioFacts {
    /// The caller's file as `audio_in.judge` read it (`facts["input"]` is its `public`).
    pub given: Judged,
    /// The NORMALISED file as judged again, when `--audio-normalize` ran: the bytes the page is handed (`facts["sent"]`). `None` means the input itself is what is sent.
    pub normalised: Option<Judged>,
    /// `facts["normalized"]`: the adapter's block of `tool, version, use, binary, input_sha256, output_sha256, argv_shape` and the normalised file's own `output` facts (key order the Python's).
    pub normalized: Option<Value>,
    /// `facts["post"]`: the adapter's whole `post[0]` block, which the sidecar's `post` list carries after `audio-mux`.
    pub post: Option<Value>,
}

impl AudioFacts {
    /// `facts["sent"]`: the file the page is handed.
    #[must_use]
    pub fn sent(&self) -> &Judged {
        self.normalised.as_ref().unwrap_or(&self.given)
    }
}

/// `_result(state, reason, **more)`: the dict `run` returns for a request it did not cut.
#[must_use]
pub fn result(state: &str, reason: &str, detail: &Value) -> Value {
    let mut res = d(vec![("state", Value::Str(state.to_string())), ("reason", Value::Str(reason.to_string())), ("out", Value::Null), ("sidecar", Value::Null), ("evidence", Value::Bool(false))]);
    if matches!(detail, Value::Dict(items) if !items.is_empty()) {
        res.insert("detail", detail.clone());
    }
    res
}

/// `run`'s answer for a [`Stop`]: a refusal as it is, an exception as `unverified:cut-failed`.
#[must_use]
pub fn answer(stop: &Stop) -> Value {
    match stop {
        Stop::Refused(r) => result(&r.state, &r.reason, &r.detail),
        Stop::Failed(class) => result("unverified:cut-failed", &format!("iris could not complete the cut ({class}); nothing was written"), &Value::Dict(vec![])),
    }
}

fn typed(s: &str) -> String {
    iris_session::pyprint::encode_real(s)
}

fn shown(s: &str, limit: usize) -> String {
    printable(&typed(s), limit)
}

fn refuse(state: &str, reason: &str) -> Stop {
    Stop::Refused(CutRefused::new(state, reason))
}

/// `os.path.abspath` for the frozen module: a failure is the exception it raises, except a working directory this build cannot read as text (D-21b), which is refused by name in `state`'s own shape.
fn abspath(path: &str, state: &str) -> Result<String, Stop> {
    pyos::abspath(path).map_err(|class| {
        if class == "UnicodeDecodeError" {
            refuse(state, "a working directory that is not UTF-8, so a relative path cannot be made absolute; name it by an absolute path")
        } else {
            Stop::Failed(class.to_string())
        }
    })
}

/// `_judge_take(raw)`: `Ok((absolute path, size))` for the caller's take: a regular file, not a symlink, named without a control character or a leading `-`, an mp4 by its first bytes, bounded.
fn judge_take(raw: &str) -> Result<(String, u64), Stop> {
    let bad = |why: String| Stop::Refused(CutRefused::new("refused:take", &why));
    if raw.is_empty() {
        return Err(bad("the take is not a path".to_string()));
    }
    if raw.chars().any(|c| (c as u32) < 0x20) || raw.contains('\x7f') {
        return Err(bad("the take's name holds a control character".to_string()));
    }
    if raw.starts_with('-') {
        let s = shown(raw, 120);
        return Err(bad(format!("the take {} starts with '-'; name it ./{s}", iris_script::pyrepr::str_repr(&s))));
    }
    let absolute = abspath(raw, "refused:take")?;
    let st = match std::fs::symlink_metadata(&absolute) {
        Ok(m) => m,
        Err(e) => return Err(bad(format!("the take could not be read ({})", pyos::class_of_error(&e)))),
    };
    if st.file_type().is_symlink() {
        return Err(bad("the take is a symbolic link; name the file it points at".to_string()));
    }
    if !st.file_type().is_file() {
        return Err(bad("the take is not a regular file".to_string()));
    }
    if st.len() == 0 || st.len() > MAX_TAKE_BYTES {
        return Err(bad(format!("the take is {} bytes; iris cuts a take of 1 byte to {MAX_TAKE_BYTES}", st.len())));
    }
    let mut head = [0u8; 12];
    let got = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(&absolute).and_then(|mut f| {
        let mut n = 0;
        // `os.read(fd, 12)` is one read; a regular file gives all it has (at most 12) in it
        loop {
            match f.read(&mut head[n..]) {
                Ok(m) => {
                    n += m;
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(n)
    });
    let got = match got {
        Ok(n) => n,
        Err(e) => return Err(bad(format!("the take could not be read ({})", pyos::class_of_error(&e)))),
    };
    if got < 8 || &head[4..8] != b"ftyp" {
        return Err(bad("the take is not an mp4 (its first bytes carry no `ftyp`)".to_string()));
    }
    Ok((absolute, st.len()))
}

/// `_read_sidecar(path)`: `(document, sha256 of the file's bytes)`, or the sentence of a `refused:timeline`.
fn read_sidecar(path: &str) -> Result<(Value, String), String> {
    let lost = |e: std::io::Error| format!("the take's sidecar timeline could not be read ({})", pyos::class_of_error(&e));
    let st = std::fs::metadata(path).map_err(lost)?;
    if st.len() > MAX_SIDECAR_BYTES {
        return Err(format!("the sidecar is {} bytes, over the {MAX_SIDECAR_BYTES} bound", st.len()));
    }
    let raw = std::fs::read(path).map_err(lost)?;
    let Ok(doc) = iris_script::pyjson::loads_text_limited(&raw, SIDECAR_JSON_DEPTH) else {
        return Err("the sidecar is not readable JSON".to_string());
    };
    if !matches!(doc, Value::Dict(_)) {
        return Err("the sidecar is not an object".to_string());
    }
    Ok((doc, sha256_hex(&raw)))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    ctx.update(bytes);
    hex(ctx.finish().as_ref())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `_sha256_file(path)`: streamed, 1 MiB at a time.
fn sha256_file(path: &str) -> std::io::Result<String> {
    let mut f = std::fs::File::open(path)?;
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut block = vec![0u8; 1 << 20];
    loop {
        let n = match f.read(&mut block) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if n == 0 {
            break;
        }
        ctx.update(&block[..n]);
    }
    Ok(hex(ctx.finish().as_ref()))
}

/// `float(x or 0)` for a frame's width or height: the number, or the exception class the frozen module would raise.
fn float_or_zero(v: Option<&Value>) -> Result<f64, &'static str> {
    match v {
        None | Some(Value::Null) => Ok(0.0),
        Some(Value::Bool(b)) => Ok(if *b { 1.0 } else { 0.0 }),
        Some(Value::Int(i)) => Ok(*i as f64),
        Some(Value::BigInt(t)) => match t.parse::<f64>() {
            Ok(x) if x.is_finite() => Ok(x),
            _ => Err("OverflowError"),
        },
        Some(Value::Float(f)) => Ok(*f),
        Some(Value::Str(s)) if s.is_empty() => Ok(0.0),
        Some(Value::Str(s)) => iris_verdict::pystr::float_from_str(s).ok_or("ValueError"),
        Some(Value::List(l)) if l.is_empty() => Ok(0.0),
        Some(Value::Dict(items)) if items.is_empty() => Ok(0.0),
        Some(_) => Err("TypeError"),
    }
}

fn is_none(v: Option<&Value>) -> bool {
    matches!(v, None | Some(Value::Null))
}

/// `the_plan.output_seconds()` as a float.
fn seconds_of(v: &Value) -> f64 {
    match v {
        Value::Int(i) => *i as f64,
        other => num(other),
    }
}

/// `_prepare_audio(audio, audio_offset_ms, audio_normalize)`: judge the supplied file BEFORE a browser exists, and normalise it when asked.
///
/// The bytes the page is handed are the bytes that were hashed. With `normalize` the adapter's `loudnorm` runs on the file in a private `iris-cut-audio-` directory (an optional ffmpeg: absent, incapable,
/// failing or timing out is its named refusal and never a lesser file), the input's hash on the adapter's read must equal the one this read took, and the NORMALISED file is judged again, so the same
/// door covers what ffmpeg wrote. The directory is removed on every exit (it drops here), and by the interrupt scope while a child runs.
fn prepare_audio(path: &str, normalize: bool, env: &dyn Env, door: &Door, bounds: &Bounds, located: Option<&Located>) -> Result<AudioFacts, Stop> {
    let given = match audio_in::judge(path) {
        Ok(j) => j,
        Err(AudioError::Refused(r)) => return Err(Stop::Refused(CutRefused { state: r.state, reason: r.reason, detail: r.detail })),
        Err(AudioError::Raised(class)) => return Err(Stop::Failed(class)),
    };
    if !normalize {
        return Ok(AudioFacts { given, normalised: None, normalized: None, post: None });
    }
    // `tempfile.mkdtemp(prefix="iris-cut-audio-")`: a temporary directory this build cannot name as text is refused by name (D-21b); one it cannot use is the exception the Python would raise
    let tmp = match dirs::temp_dir(env) {
        Ok(t) => t,
        // D-21b: the Python carries the bytes of a temporary directory this build cannot read as text; the answer is the one a private directory that could not be made gets, naming the variable
        Err(TempDirError::NotUnicode(name)) => {
            return Err(refuse("unverified:ffmpeg-failed", &format!("iris could not make a private directory to work in (the environment variable {name} is not UTF-8, so no temporary directory was chosen)")));
        }
        Err(e) => return Err(Stop::Failed(if matches!(e, TempDirError::NoUsableCandidate) { "FileNotFoundError" } else { "OSError" }.to_string())),
    };
    let work = ProfileDir::create_prefixed(Path::new(&tmp), AUDIO_WORK_PREFIX).map_err(|e| Stop::Failed(pyos::class_of_error(&e).to_string()))?;
    let produced = work.path().join("normalized.mp4").to_string_lossy().into_owned();
    let request = Request { source: path, out: &produced, outside_root: true, timeout_s: None };
    let res = pipeline::run_use_located(Use::Loudnorm, env, door, &request, bounds, located);
    let text_of = |key: &str| res.get(key).and_then(Value::as_str).filter(|t| !t.is_empty());
    if text_of("state") != Some("normalised") {
        return Err(refuse(text_of("state").unwrap_or("unverified:ffmpeg-failed"), text_of("reason").unwrap_or("the normalise did not finish")));
    }
    let block = match res.get("post") {
        Some(Value::List(list)) if !list.is_empty() => list[0].clone(),
        _ => Value::Dict(vec![]),
    };
    if block.get("input_sha256").and_then(Value::as_str) != Some(given.sha256.as_str()) {
        return Err(refuse("refused:audio", "the audio changed between the cut's read and the adapter's, so it was not normalised"));
    }
    let normal = match audio_in::judge(&produced) {
        Ok(j) => j,
        Err(AudioError::Refused(r)) => return Err(refuse(&r.state, &format!("the normalised file: {}", r.reason))),
        Err(AudioError::Raised(class)) => return Err(Stop::Failed(class)),
    };
    let field = |key: &str| block.get(key).cloned().unwrap_or(Value::Null);
    let normalized = d(vec![
        ("tool", field("tool")),
        ("version", field("version")),
        ("use", field("use")),
        ("binary", field("binary")),
        ("input_sha256", field("input_sha256")),
        ("output_sha256", field("output_sha256")),
        ("argv_shape", field("argv_shape")),
        ("output", normal.public()),
    ]);
    drop(work);
    Ok(AudioFacts { given, normalised: Some(normal), normalized: Some(normalized), post: Some(block) })
}

/// [`judge`] as the shipped front runs it: the process's own environment, the adapter's default bounds (and, in a conformance build, the one it was handed) and the `ffmpeg` that environment names. The one
/// place the front crate reaches the adapter's types, so `cut_cli.rs` names no `ffmpeg` (`tests/ffmpeg_scope.rs`).
pub fn judge_here(ask: &Ask, env: &dyn Env, door: &Door, vendor_dir: Option<&Path>) -> Result<Ready, Stop> {
    judge(ask, env, door, vendor_dir, &Bounds::current(), None)
}

/// `run`'s `_run` up to the browser: judge `ask` in the frozen order. `vendor_dir` is a vendor directory to read the encoder from (a conformance build's tree a case edited, and the tests'); `None`
/// is the shipped build, which re-hashes the encoder compiled into it (`vendor::load_embedded`) and needs no tree. `env` and `bounds` are the process's own environment and the adapter's bounds (a conformance build reads
/// `ffmpeg.USE_TIMEOUT`: [`Bounds::current`]); `located` names the `ffmpeg` to run, where `None` is the one this process's own environment names (only a test names one). `Ok` is a request the browser stages take over.
pub fn judge(ask: &Ask, env: &dyn Env, door: &Door, vendor_dir: Option<&Path>, bounds: &Bounds, located: Option<&Located>) -> Result<Ready, Stop> {
    let out_value = Value::Str(typed(&ask.out));
    let audio_given = ask.audio.is_some();
    let offset_value = ask.audio_offset_ms.map(Value::Float);
    let gif_req = check_gif_args(ask.gif, ask.gif_fps.as_ref(), ask.gif_width.as_ref(), &out_value, audio_given, offset_value.as_ref(), ask.audio_normalize)?;
    let gif = match gif_req {
        // re-hashed BEFORE a take is read or a browser exists: a tampered encoder never runs
        Some(req) => {
            // the shipped build carries the encoder and its manifest (no directory named), and still re-hashes them against the literal pin before anything runs
            let loaded = match vendor_dir {
                Some(vendor) => load_gifenc(vendor)?,
                None => super::vendor::load_embedded()?,
            };
            Some((req, loaded))
        }
        None => None,
    };
    check_audio_args(audio_given, offset_value.as_ref(), ask.audio_normalize)?;
    if !ASPECTS.iter().any(|(name, _)| *name == ask.aspect) {
        let names: Vec<&str> = ASPECTS.iter().map(|(n, _)| *n).collect();
        return Err(refuse("refused:aspect", &format!("aspect {} is not one of {}", iris_script::pyrepr::str_repr(&shown(&ask.aspect, 40)), names.join(", "))));
    }
    let cursor = ask.cursor_style.as_ref().map_or(Value::Null, |c| Value::Str(c.clone()));
    check_cursor_style(&cursor)?;
    if ask.out.is_empty() {
        return Err(refuse("refused:out", "no output path was given"));
    }
    let (take_abs, take_bytes) = judge_take(&ask.take)?;
    let sidecar_path = match ask.timeline.as_deref().filter(|t| !t.is_empty()) {
        Some(t) => t.to_string(),
        None => format!("{take_abs}.json"),
    };
    let (doc, sidecar_sha256) = read_sidecar(&sidecar_path).map_err(|why| refuse("refused:timeline", &why))?;
    let dict_of = |key: &str| -> Value {
        match doc.get(key) {
            Some(v @ Value::Dict(_)) => v.clone(),
            _ => Value::Dict(vec![]),
        }
    };
    let (takeinfo, file_) = (dict_of("take"), dict_of("file"));
    if !matches!(doc.get("timeline"), Some(Value::Dict(_))) {
        return Err(refuse("refused:timeline", "the sidecar carries no timeline (a rehearsal or a take that never filmed)"));
    }
    if takeinfo.get("film_state").and_then(Value::as_str) != Some("recorded") || !is_none(file_.get("partial")) || !matches!(file_.get("sha256"), Some(Value::Str(_))) {
        let state = match takeinfo.get("film_state") {
            None => "None".to_string(),
            Some(v) => iris_script::pyrepr::str_of(v),
        };
        return Err(refuse(
            "refused:not-recorded",
            &format!(
                "the take's film_state is {} and a cut is made only from a take that was recorded and whole (no partial film, a hash on record)",
                iris_script::pyrepr::str_repr(&printable(&state, 80))
            ),
        ));
    }
    let problems = iris_ritual::timeline_schema::validate_sidecar(&doc, None); // the film is rehashed once, below
    if let Some(first) = problems.first() {
        return Err(refuse("refused:timeline", &format!("the timeline does not hold the schema: {}", printable(first, 240))));
    }
    let actual = match sha256_file(&take_abs) {
        Ok(h) => h,
        Err(e) => return Err(refuse("refused:take", &format!("the take could not be read ({})", pyos::class_of_error(&e)))),
    };
    let recorded = file_.get("sha256").and_then(Value::as_str).unwrap_or_default();
    if actual != recorded {
        return Err(refuse(
            "refused:take-mismatch",
            &format!("the take hashes to {actual} and its sidecar says {recorded}: it is not the film this timeline describes"),
        ));
    }
    let info = iris_ritual::mp4::read(&take_abs);
    if !info.ok || info.complete == Some(false) {
        let why = [info.error.as_deref(), info.incomplete_reason.as_deref()].into_iter().flatten().find(|s| !s.is_empty()).unwrap_or("None");
        return Err(refuse("refused:take", &format!("the take's box tree does not parse ({})", printable(why, 160))));
    }
    let timeline = doc.get("timeline").cloned().unwrap_or(Value::Null);
    let frame = match timeline.get("frame") {
        Some(f @ Value::Dict(items)) if !items.is_empty() => f.clone(),
        _ => Value::Dict(vec![]),
    };
    let frame_w = float_or_zero(frame.get("width")).map_err(|c| Stop::Failed(c.to_string()))?;
    let frame_h = float_or_zero(frame.get("height")).map_err(|c| Stop::Failed(c.to_string()))?;
    if (info.track_width, info.track_height) != (Some(frame_w), Some(frame_h)) {
        let show = |v: Option<f64>| v.map_or("None".to_string(), |x| iris_verdict::pystr::float_repr(x));
        let shown_of = |v: Option<&Value>| v.map_or("None".to_string(), iris_script::pyrepr::str_of);
        return Err(refuse(
            "refused:timeline",
            &format!("the film is {}x{} and its timeline describes a {}x{} frame", show(info.track_width), show(info.track_height), shown_of(frame.get("width")), shown_of(frame.get("height"))),
        ));
    }
    let mut opts = PlanOptions { source_size: None, trim: Value::Null, cursor_style: cursor, zoom_fit: ask.zoom_fit, ramps: ask.ramps, ramp_badge: ask.ramp_badge };
    let mut idle_trim = None;
    if ask.trim_idle {
        // P6-32 S4: a live take's idle gaps, as trim spans (after the caller's own, within the same bound)
        idle_trim = Some(idle_account(&timeline, MAX_TRIMS));
        opts.trim = Value::List(idle_spans(&timeline, MAX_TRIMS));
    }
    let the_plan = plan(&timeline, &Value::Str(ask.aspect.clone()), &opts)?;
    if let Some(account) = idle_trim.as_mut() {
        let gone: Vec<&super::trim::Removed> = the_plan.removed.iter().filter(|r| r.why == "idle").collect();
        let mut seconds = 0.0;
        for r in &gone {
            seconds += r.t1 - r.t0;
        }
        account.insert("removed_rows", Value::Int(gone.len() as i64));
        // `round(sum(...), 3)`: the sum of nothing is the int 0, and `round(0, 3)` is an int
        account.insert("removed_seconds", if gone.is_empty() { Value::Int(0) } else { Value::Float(super::util::round_to(seconds, 3)) });
    }
    if seconds_of(&the_plan.kept_seconds()) < KEPT_MIN_S {
        // NOTHING IS KEPT (P7-40): every second of the film is a hidden step that succeeded. A film with no frame in it is not a cut, so it is refused before a browser exists
        let mut ids: Vec<String> = the_plan.removed.iter().flat_map(|r| r.steps.iter().map(|sid| printable(sid, 40))).collect();
        ids.sort();
        ids.dedup();
        if ids.is_empty() {
            ids.push("a trim".to_string());
        }
        return Err(refuse(
            "refused:no-frames",
            &format!(
                "every part of the film is removed ({}), so the cut would hold no frame; nothing was written. A hidden step that did not succeed is kept; remove `hidden` from a step, or cut a take that has a visible one",
                ids.join(", ")
            ),
        ));
    }

    // THE OUTPUT, judged by the one out-path door before anything is made.
    // an artifact root or a working directory the door cannot name as text (D-21b): its own sentence, as `refused:out`
    let target = door.out_target(&ask.out, ask.outside_root).map_err(|why| refuse("refused:out", &why))?;
    if target == take_abs || target == abspath(&sidecar_path, "refused:out")? {
        return Err(refuse("refused:out", "the output is an input file, which a derived film must never replace"));
    }
    if let Some((req, _)) = &gif {
        // a GIF is a derivative of the cut: refuse a length that cannot fit BEFORE the real-time pass (the measured film length is re-checked after it)
        let delay = num(req.get("delay_cs").unwrap_or(&Value::Null));
        let output = seconds_of(&the_plan.output_seconds());
        let est = gif_frame_count(output.max(1e-6), delay);
        if est > GIF_FRAMES_MAX {
            let fps = match req.get("fps") {
                Some(Value::Int(i)) => *i,
                _ => 0,
            };
            return Err(refuse(
                "refused:gif-frames",
                &format!("the cut keeps {output:.1} s, which is {est} GIF frames at {fps} fps; a GIF is at most {GIF_FRAMES_MAX} frames (trim the take, or ask for a lower --gif-fps). Nothing was written"),
            ));
        }
    }
    let skeleton = br#"{"iris_version": "0", "post": [], "derived_from": {}, "evidence": false}"#;
    let first_body: &[u8] = if gif.is_some() { b"GIF89a" } else { b"\x00\x00\x00\x18ftypisom" };
    let sidecar_out = format!("{}.json", ask.out);
    for (path, body) in [(ask.out.as_str(), first_body), (sidecar_out.as_str(), &skeleton[..])] {
        if let Some(refusal) = door.out_check(path, body, ask.outside_root, &[]) {
            return Err(refuse("refused:out", &refusal));
        }
    }
    for path in [ask.out.as_str(), sidecar_out.as_str()] {
        let held = door.out_target(path, ask.outside_root).map_err(|why| refuse("refused:out", &why))?;
        if std::fs::symlink_metadata(&held).is_ok() {
            return Err(refuse(
                "refused:out-exists",
                &format!("{} already exists, and iris never replaces a file with a derived one; remove it (or name another output) and run this again", shown(&held, 200)),
            ));
        }
    }

    let audio = match ask.audio.as_deref() {
        // judged (read once, hashed, bounded, format and decoded size, and normalised when asked) before a browser exists
        Some(path) => Some(prepare_audio(path, ask.audio_normalize, env, door, bounds, located)?),
        None => None,
    };
    Ok(Ready { plan: the_plan, take_abs, take_bytes, take_sha256: actual, take_info: info, sidecar_path, sidecar: doc, sidecar_sha256, idle_trim, gif, audio })
}
