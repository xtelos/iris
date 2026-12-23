//! One use of the adapter, start to finish (`_judge_input`, `_stage_input`, `_use`, `_pipeline`, `_run_use`, `_check_output`, `_read_output`, `remux`, `aac` and `loudnorm` of the frozen `iris/ffmpeg.py`).
//!
//! THE ORDER OF THE CHECKS IS THE CONTRACT, and it is the Python's: the closed use list (the type), the armed test clock (C-30), the capability (no spawn beyond the probe, no read of the input), the
//! input's metadata, the output named at all, the output judged by the one out-path door (nothing made yet), "already exists" for the film and its sidecar, THEN a private directory, the staged input,
//! the child, the checked result, the write of the film, and the sidecar that names it. Every outcome is a named state and every refusal has the Python's state, words and arm; none is an exception.
//!
//! WHAT RUNS. The caller's path is read ONCE, by iris, through one `O_NOFOLLOW` descriptor whose identity must still be the `lstat` the input was judged by, while it is hashed and copied into a fresh
//! mode-0700 directory ([`iris_proc::profile::ProfileDir`], `iris-ffmpeg-p<pid>t<start>-<random>`, removed on drop and by an interrupt), so what ffmpeg reads is byte for byte what was hashed and a caller
//! string never reaches argv: the names ffmpeg sees are `source.bin` and `result.mp4` in that directory.
//!
//! WHAT IS LEFT BEHIND. Nothing, on every path: a failure, a timeout, a child stopped at a bound, an output that fails its checks, a refusal and an interrupt each leave the output directory untouched and
//! the private directory gone with its process group (the child's group is taken by [`super::child::run`] before this returns, and by the interrupt scope while it runs). The one thing ever written outside
//! the private directory is the film and then its sidecar, and a film whose sidecar cannot be written is removed again, by the identity the write produced.
//!
//! D-20 (the owner, 2026-12-12, P8-48 plan Q1): STRICTER THAN THE PYTHON in one place. The Python checks that the film's name is free and then renames over whatever is there (its own docstring says the two
//! are not atomic). Here the FILM is claimed with a write that cannot replace (`link(2)`, as `iris cut` claims its names), so a file created between the check and the write is never overwritten and the
//! answer is the check's own `refused:out-exists`. The sidecar is written as the Python writes it (an atomic replace): a no-replace claim on it would change the wording the case
//! `st-cli-remux-sidecar-unwritable` holds, and the name was checked free a moment before.
//!
//! WHAT IS REFUSED BY NAME (P8-48c stage 4, D-21b). Three things the Python carries as bytes and this build reads as text: a temporary-directory variable that is not UTF-8 (`unverified:ffmpeg-failed`, the
//! state of every private directory that could not be made), a working directory that is not UTF-8 when a relative input must be made absolute (`refused:input`), and an artifact root or working
//! directory the out-path door cannot name (`refused:out`, the door's own sentence). Nothing is handed to the Python and no answer is half of one.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use iris_proc::profile::ProfileDir;
use iris_state::dirs::{self, Env, TempDirError};
use iris_state::outpath::{is_exists_refusal, Door};
use iris_state::testclock;
use iris_verdict::Value;

use super::argv::{argv_shape, build_argv, sniff};
use super::child::{reason_of, run, RunState};
use super::detect::{detect_located, locate, public, Detected, Located};
use super::{Bounds, Use};
use crate::cut::util::{d, n, pct_g, printable, s};
use crate::pyos;

/// What the caller asks of one use: `remux(source, out, outside_root, timeout)`.
#[derive(Clone, Debug)]
pub struct Request<'a> {
    pub source: &'a str,
    pub out: &'a str,
    pub outside_root: bool,
    /// `timeout`: `None` is the frozen default (`USE_TIMEOUT`, [`Bounds::use_timeout_s`]); a finite positive number is that many seconds, at most `TIMEOUT_MAX`.
    pub timeout_s: Option<f64>,
}

/// The `STATES_OK` of the frozen module: the state a use that worked answers.
#[must_use]
pub fn ok_state(use_: Use) -> &'static str {
    match use_ {
        Use::Remux => "remuxed",
        Use::Aac => "transcoded",
        Use::Loudnorm => "normalised",
    }
}

/// `sidecar_path(out)`.
#[must_use]
pub fn sidecar_path(out: &str) -> String {
    format!("{out}.json")
}

/// `_result(use, state, reason, **more)`: `{state, reason, use, out, sidecar}` and then what `more` adds.
fn result(use_: Use, state: &str, reason: Option<&str>) -> Value {
    d(vec![("state", s(state)), ("reason", reason.map_or(Value::Null, s)), ("use", s(use_.name())), ("out", Value::Null), ("sidecar", Value::Null)])
}

fn refused_input(use_: Use, why: &str) -> Value {
    result(use_, "refused:input", Some(why))
}

/// `iris could not make a private directory to work in (...)`: the one answer of a private directory that could not be had, whatever the reason (`mkdtemp` raising in the frozen module).
fn private_dir_failed(use_: Use, why: &str) -> Value {
    result(use_, "unverified:ffmpeg-failed", Some(&format!("iris could not make a private directory to work in ({why})")))
}

/// What a temporary-directory variable that is not UTF-8 says (D-21b): the Python carries its bytes, this build reads text, and says which variable it could not read.
fn not_utf8_words(name: &str) -> String {
    format!("the environment variable {name} is not UTF-8, so no temporary directory was chosen")
}

/// What `_use` answers for an exception: its TYPE only (a message can hold a path).
fn failed(use_: Use, class: &str) -> Value {
    result(use_, "unverified:ffmpeg-failed", Some(&format!("iris could not complete the {} ({class}); nothing was written", use_.name())))
}

/// `text.printable(str, limit)` of a caller-supplied string: the one escape, over text whose real U+10FFFF is doubled so no input can pass for a stand-in.
fn shown(text: &str, limit: usize) -> String {
    printable(&iris_session::pyprint::encode_real(text), limit)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn read_retrying(file: &mut fs::File, buf: &mut [u8]) -> std::io::Result<usize> {
    loop {
        match file.read(buf) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            other => return other,
        }
    }
}

/// What `_judge_input` found: the absolute path and what `lstat` said, or a sentence, or the exception the frozen module would raise.
enum Judged {
    Ok(String, fs::Metadata),
    Why(String),
    Raised(&'static str),
}

/// Why `os.path.abspath` gave no path.
enum Early {
    /// The exception class the frozen module would raise.
    Raised(&'static str),
    /// A working directory this build cannot read as text (D-21b): the frozen module carries its bytes, so a relative input is refused by name here.
    Why(String),
}

/// `os.path.abspath` for the frozen module: a failure is the exception it raises, except a working directory that is not UTF-8, which is refused by name (D-21b).
fn abspath(path: &str) -> Result<String, Early> {
    pyos::abspath(path).map_err(|class| {
        if class == "UnicodeDecodeError" {
            Early::Why("a working directory that is not UTF-8, so a relative path cannot be made absolute; name the input by an absolute path".to_string())
        } else {
            Early::Raised(class)
        }
    })
}

/// `_judge_input(use, raw)`: reads nothing but metadata.
fn judge_input(raw: &str, bounds: &Bounds) -> Judged {
    if raw.is_empty() {
        return Judged::Why("the input is not a path".to_string());
    }
    if raw.chars().any(|c| (c as u32) < 0x20) || raw.contains('\x7f') {
        return Judged::Why("the input name holds a control character (a newline or NUL cannot be a file name iris will hand to a tool)".to_string());
    }
    if raw.starts_with('-') {
        let name = shown(raw, 120);
        return Judged::Why(format!("the input {} starts with '-', which a tool would read as an option; name it ./{name}", iris_script::pyrepr::str_repr(&name)));
    }
    let absolute = match abspath(raw) {
        Ok(a) => a,
        Err(Early::Raised(class)) => return Judged::Raised(class),
        Err(Early::Why(why)) => return Judged::Why(why),
    };
    let st = match fs::symlink_metadata(&absolute) {
        Ok(st) => st,
        Err(e) => {
            let class = pyos::class_of_error(&e);
            return Judged::Why(if class == "FileNotFoundError" { format!("no such file: {}", shown(&absolute, 200)) } else { format!("cannot read {} ({class})", shown(&absolute, 200)) });
        }
    };
    if st.file_type().is_symlink() {
        return Judged::Why(format!("{} is a symbolic link, and iris reads the file itself, never where a link points", shown(&absolute, 200)));
    }
    if !st.file_type().is_file() {
        return Judged::Why(format!("{} is not a regular file", shown(&absolute, 200)));
    }
    if st.len() == 0 {
        return Judged::Why(format!("{} is empty", shown(&absolute, 200)));
    }
    if st.len() > bounds.max_input_bytes {
        return Judged::Why(format!("{} is {} bytes, larger than the {} iris will pass to ffmpeg", shown(&absolute, 200), st.len(), bounds.max_input_bytes));
    }
    Judged::Ok(absolute, st)
}

/// What `_stage_input` read: the hash of every byte, how many, and the first 64.
struct Staged {
    sha256: String,
    bytes: u64,
    head: Vec<u8>,
}

/// `_stage_input(absolute, lst, dest)`: copy the input into `dest` while hashing it. One read, through a no-follow descriptor whose identity must still be the `lstat`'s: what ffmpeg reads (the private
/// copy) is byte for byte what was hashed, whatever happens to the original. `Err` is the sentence of a `refused:input`.
///
/// The descriptor is opened `O_NONBLOCK` (a FIFO swapped in after the `lstat` must not hang the open) and STAYS so: it is read only after `fstat` says it is a regular file, whose reads never return
/// `EAGAIN`, so the Python's `set_blocking(True)` has no effect to port (and `fcntl` would be an `unsafe` this directory does not carry).
fn stage_input(absolute: &str, lst: &fs::Metadata, dest: &Path, bounds: &Bounds) -> Result<Staged, String> {
    let cap = bounds.max_input_bytes;
    let mut src = match OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC).open(absolute) {
        Ok(f) => f,
        Err(e) => return Err(format!("cannot open {} ({})", shown(absolute, 200), pyos::class_of_error(&e))),
    };
    let could_not = |e: &std::io::Error| format!("could not read {} ({})", shown(absolute, 200), pyos::class_of_error(e));
    let st = src.metadata().map_err(|e| could_not(&e))?;
    if !st.file_type().is_file() || (st.dev(), st.ino()) != (lst.dev(), lst.ino()) {
        return Err(format!("{} changed while it was being read, so iris did not use it", shown(absolute, 200)));
    }
    let mut dst = OpenOptions::new().write(true).create_new(true).custom_flags(libc::O_CLOEXEC).mode(0o600).open(dest).map_err(|e| could_not(&e))?;
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    let (mut total, mut head) = (0u64, Vec::new());
    let mut chunk = vec![0u8; 1 << 20];
    loop {
        let got = read_retrying(&mut src, &mut chunk).map_err(|e| could_not(&e))?;
        if got == 0 {
            break;
        }
        if head.is_empty() {
            head = chunk[..got.min(64)].to_vec();
        }
        total += got as u64;
        if total > cap {
            return Err(format!("{} grew past the {cap} bytes iris will pass to ffmpeg while it was read", shown(absolute, 200)));
        }
        digest.update(&chunk[..got]);
        dst.write_all(&chunk[..got]).map_err(|e| could_not(&e))?;
    }
    Ok(Staged { sha256: hex(digest.finish().as_ref()), bytes: total, head })
}

/// `_check_output(produced)`: what is wrong with the child's output file (a sentence), or the box tree's reading of it.
fn check_output(produced: &Path, bounds: &Bounds) -> Result<iris_ritual::mp4::Film, String> {
    let Ok(st) = fs::symlink_metadata(produced) else { return Err("left no output file".to_string()) };
    if st.file_type().is_symlink() || !st.file_type().is_file() {
        return Err("left something other than a regular file as its output".to_string());
    }
    if st.nlink() != 1 {
        return Err("left an output with more than one link".to_string());
    }
    if st.len() == 0 {
        return Err("left an empty output".to_string());
    }
    if st.len() > bounds.max_input_bytes + bounds.output_slack_bytes {
        return Err("left an output past the size bound".to_string());
    }
    let info = iris_ritual::mp4::read(&produced.to_string_lossy());
    if !info.ok {
        return Err(format!("its output is not a readable mp4 ({})", shown(info.error.as_deref().unwrap_or("None"), 160)));
    }
    if info.movie_duration_s.is_none_or(|d| d.is_nan() || d <= 0.0) {
        return Err("its output carries no duration, which is the defect this use exists to fix".to_string());
    }
    Ok(info)
}

/// A remux is a STREAM COPY, so every video and audio track of the input arrives with every sample it declared (P8-48 review round 2, MED-2). Under a memory limit ffmpeg drops the samples of a
/// track whose index it cannot build, goes on and exits 0, and a damaged input does the same: either way a readable film with a duration and one good track would have been called `remuxed`.
/// The tracks are compared per kind in order (the template maps all video, then all audio); a track the input declares empty is not expected in the output; a shortfall in the track count or
/// in any track's samples, or a count that differs at all, is the answer. `None` is a copy that kept everything it was given.
fn lost_samples(input: &iris_ritual::mp4::Film, output: &iris_ritual::mp4::Film) -> Option<String> {
    let (had, has) = (input.declared_tracks(), output.declared_tracks());
    for kind in ["video", "audio"] {
        let want: Vec<u64> = had.iter().filter(|(k, n)| k == kind && *n > 0).map(|(_, n)| *n).collect();
        let got: Vec<u64> = has.iter().filter(|(k, n)| k == kind && *n > 0).map(|(_, n)| *n).collect();
        if got.len() < want.len() {
            return Some(format!(
                "it lost samples: the input declares {} {kind} track(s) and the output has {}, so a copy that drops what it cannot index (the child's memory limit, or a damaged input, does this) was not a remux",
                want.len(),
                got.len()
            ));
        }
        for (i, (w, g)) in want.iter().zip(&got).enumerate() {
            if w != g {
                return Some(format!(
                    "it lost samples: {kind} track {} declares {w} samples in the input and the output holds {g}, so a copy that drops what it cannot index (the child's memory limit, or a damaged input, does this) was not a remux",
                    i + 1
                ));
            }
        }
    }
    None
}

/// `_read_output(produced)`: the bytes the child wrote and their hash, through a no-follow descriptor; `None` when they cannot be read back.
fn read_output(produced: &Path) -> Option<(Vec<u8>, String)> {
    let mut file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(produced).ok()?;
    let mut data = Vec::new();
    let mut chunk = vec![0u8; 1 << 20];
    loop {
        let got = read_retrying(&mut file, &mut chunk).ok()?;
        if got == 0 {
            break;
        }
        data.extend_from_slice(&chunk[..got]);
    }
    let sha = hex(ring::digest::digest(&ring::digest::SHA256, &data).as_ref());
    Some((data, sha))
}

fn now_unix() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0.0, |t| t.as_secs_f64())
}

/// `_timeout_for(value)`.
fn timeout_for(bounds: &Bounds, value: Option<f64>) -> f64 {
    match value {
        Some(v) if v.is_finite() && v > 0.0 => v.min(bounds.timeout_max_s),
        _ => bounds.use_timeout_s,
    }
}

fn text_or_null(v: Option<&String>) -> Value {
    v.map_or(Value::Null, |t| s(t))
}

/// `_pipeline(use, source, out, outside_root, timeout)` over this process's own `IRIS_FFMPEG` and `PATH`, with the promise `_use` makes good: a state is returned, never a panic.
pub fn run_use(use_: Use, env: &dyn Env, door: &Door<'_>, req: &Request<'_>, bounds: &Bounds) -> Value {
    run_use_located(use_, env, door, req, bounds, None)
}

/// [`run_use`] with the binary the caller already located (`None` is this process's own `IRIS_FFMPEG` and `PATH`, read after the armed-clock refusal, as the frozen module reads them at call time):
/// the seam a test uses to name a stand-in and lower [`Bounds`] without touching the process environment.
pub fn run_use_located(use_: Use, env: &dyn Env, door: &Door<'_>, req: &Request<'_>, bounds: &Bounds, located: Option<&Located>) -> Value {
    // a temporary-directory variable this build cannot read as text is refused by name (D-21b), before anything is probed or read: the probe and the run each make a private directory under it
    if let Err(TempDirError::NotUnicode(name)) = dirs::temp_candidates(env) {
        return private_dir_failed(use_, &not_utf8_words(name));
    }
    if testclock::arm(env).is_some() {
        // P8-13 (C-30): the child is spawned and bounded on readings, which are virtual under the test clock.
        let mut res = result(use_, testclock::REFUSED, Some(&testclock::refusal("run ffmpeg")));
        res.insert("capability", s(use_.name()));
        return res;
    }
    let found = match located {
        Some(loc) => detect_located(env, false, loc, bounds),
        None => detect_located(env, false, &locate(), bounds),
    };
    pipeline(use_, env, door, req, bounds, &found)
}

/// [`run_use`] over a detection the caller already holds (a test names the binary, the bounds and the detection).
pub fn pipeline(use_: Use, env: &dyn Env, door: &Door<'_>, req: &Request<'_>, bounds: &Bounds, found: &Detected) -> Value {
    if !found.available {
        let mut res = result(
            use_,
            "refused:ffmpeg-absent",
            Some(&format!("no usable ffmpeg, so nothing was written: {}. ffmpeg is optional and iris writes no lesser file in its place", found.reason.as_deref().unwrap_or("None"))),
        );
        res.insert("capability", s(use_.name()));
        return res;
    }
    if !found.capabilities.get(use_) {
        let missing = found.missing_of(use_);
        let lacks = if missing.is_empty() { "what it needs".to_string() } else { missing.join(", ") };
        let mut res = result(
            use_,
            "refused:ffmpeg-incapable",
            Some(&format!("the ffmpeg at {} cannot do `{}` (it lacks: {lacks}), so nothing was written", shown(found.path.as_deref().unwrap_or("None"), 200), use_.name())),
        );
        res.insert("capability", s(use_.name()));
        res.insert("ffmpeg", public(found));
        return res;
    }
    let (absolute, lst) = match judge_input(req.source, bounds) {
        Judged::Ok(a, st) => (a, st),
        Judged::Why(why) => return refused_input(use_, &why),
        Judged::Raised(class) => return failed(use_, class),
    };
    if req.out.is_empty() {
        return result(use_, "refused:out", Some("no output path was given"));
    }
    let sample: &[u8] = b"\x00\x00\x00\x18ftypisom";
    let target = match door.out_target(req.out, req.outside_root) {
        Ok(t) => t,
        // an artifact root or a working directory the door cannot name as text (D-21b): its own sentence, as `refused:out`
        Err(why) => return result(use_, "refused:out", Some(&why)),
    };
    let same_file = fs::symlink_metadata(&target).is_ok_and(|e| (e.dev(), e.ino()) == (lst.dev(), lst.ino()));
    if target == absolute || same_file {
        return result(use_, "refused:out", Some("the output is the input file, which a derived film must never replace"));
    }
    let skeleton: &[u8] = br#"{"iris_version": "0", "post": [], "derived_from": {}, "evidence": false}"#;
    let side = sidecar_path(req.out);
    for (path, body) in [(req.out, sample), (side.as_str(), skeleton)] {
        if let Some(refusal) = door.out_check(path, body, req.outside_root, &[]) {
            return result(use_, "refused:out", Some(&refusal));
        }
    }
    // NEVER REPLACE A FILE: a derived film is written to a name that is free, or not at all. Both names count: a stray `<out>.json` is somebody's sidecar (a dangling link counts too)
    for path in [req.out, side.as_str()] {
        let held = match door.out_target(path, req.outside_root) {
            Ok(h) => h,
            Err(why) => return result(use_, "refused:out", Some(&why)),
        };
        if fs::symlink_metadata(&held).is_ok() {
            return result(use_, "refused:out-exists", Some(&exists_reason(&held)));
        }
    }
    let tmp = match dirs::temp_dir(env) {
        Ok(t) => t,
        Err(TempDirError::NotUnicode(name)) => return private_dir_failed(use_, &not_utf8_words(name)),
        Err(e) => {
            let class = if matches!(e, TempDirError::NoUsableCandidate) { "FileNotFoundError" } else { "OSError" };
            return private_dir_failed(use_, class);
        }
    };
    let work = match ProfileDir::create_prefixed(Path::new(&tmp), "iris-ffmpeg-") {
        Ok(w) => w,
        Err(e) => return result(use_, "unverified:ffmpeg-failed", Some(&format!("iris could not make a private directory to work in ({})", pyos::class_of_error(&e)))),
    };
    // `work` is removed when it drops, on every return below, and by the interrupt scope while the child runs
    run_in(use_, door, req, bounds, found, (&absolute, &lst), work.path())
}

/// The sentence `refused:out-exists` carries, from the pre-check and from the write that lost the race (D-20: the same answer).
fn exists_reason(held: &str) -> String {
    format!("{} already exists, and iris never replaces a file with a derived one; remove it (or name another output) and run this again", shown(held, 200))
}

/// `_run_use(use, found, absolute, lst, out, outside_root, work, timeout)`.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn run_in(use_: Use, door: &Door<'_>, req: &Request<'_>, bounds: &Bounds, found: &Detected, input: (&str, &fs::Metadata), work: &Path) -> Value {
    let (absolute, lst) = input;
    let (staged_path, produced) = (work.join("source.bin"), work.join("result.mp4"));
    let staged = match stage_input(absolute, lst, &staged_path, bounds) {
        Ok(s) => s,
        Err(why) => return refused_input(use_, &why),
    };
    let Some(demuxer) = sniff(&staged.head, use_) else {
        let base = absolute.rsplit('/').next().unwrap_or(absolute);
        let what = if use_ == Use::Remux {
            "an mp4 (its first bytes carry no `ftyp`), and the demuxer is forced, never probed"
        } else {
            "a wav, ogg, matroska, flac, mp3, aac or mp4 audio file by its own first bytes, and the demuxer is forced, never probed"
        };
        return refused_input(use_, &format!("{} is not {what}", shown(base, 120)));
    };
    if !found.has_demuxer(demuxer) {
        let mut res = result(
            use_,
            "refused:ffmpeg-incapable",
            Some(&format!(
                "the ffmpeg at {} has no `{}` demuxer, which this input needs, so nothing was written",
                shown(found.path.as_deref().unwrap_or("None"), 200),
                demuxer.name()
            )),
        );
        res.insert("capability", s(use_.name()));
        res.insert("ffmpeg", public(found));
        return res;
    }
    let Ok(argv) = build_argv(use_, found.path.as_deref().unwrap_or(""), &staged_path.to_string_lossy(), &produced.to_string_lossy(), demuxer) else {
        return failed(use_, "ValueError");
    };
    let timeout = timeout_for(bounds, req.timeout_s);
    let cap = bounds.max_input_bytes + bounds.output_slack_bytes;
    let ran = run(bounds, &argv, work, timeout, bounds.listing_cap, cap);
    match ran.state {
        RunState::Timeout => {
            return result(use_, "unverified:ffmpeg-timeout", Some(&format!("ffmpeg did not finish within {}s and its process group was taken; nothing was written", pct_g(timeout))));
        }
        RunState::OverCap => {
            return result(use_, "unverified:ffmpeg-failed", Some(&format!("ffmpeg wrote more than {} bytes of log and was stopped; nothing was written", bounds.log_cap)));
        }
        RunState::Exited => {}
        RunState::SpawnFailed | RunState::Unknown => {
            let why = ran.error.clone().unwrap_or_else(|| ran.state.name().to_string());
            return result(use_, "unverified:ffmpeg-failed", Some(&format!("iris could not run ffmpeg ({why})")));
        }
    }
    if ran.status != Some(0) {
        let said = reason_of(bounds, &ran.stderr);
        let status = ran.status.map_or_else(|| "None".to_string(), |c| c.to_string());
        return result(
            use_,
            "unverified:ffmpeg-failed",
            Some(&format!("ffmpeg exited {status}: {}; nothing was written", if said.is_empty() { "it said nothing" } else { &said })),
        );
    }
    let info = match check_output(&produced, bounds) {
        Ok(info) => info,
        Err(bad) => return result(use_, "unverified:ffmpeg-output", Some(&format!("ffmpeg exited 0 but {bad}; nothing was written"))),
    };
    if use_ == Use::Remux {
        // The input's own declared counts, from the bytes that were staged (and hashed): what ffmpeg was given, not what the name led to afterwards. A reader that stops short of the end of a damaged input
        // still gives what it parsed, and a shortfall against that is a loss all the same.
        let given = iris_ritual::mp4::read_bounded(&staged_path.to_string_lossy(), bounds.max_input_bytes);
        if let Some(bad) = lost_samples(&given, &info) {
            return result(use_, "unverified:ffmpeg-output", Some(&format!("ffmpeg exited 0 but {bad}; nothing was written")));
        }
    }
    let Some((data, out_sha)) = read_output(&produced) else {
        return result(use_, "unverified:ffmpeg-output", Some("ffmpeg exited 0 but its output could not be read back; nothing was written"));
    };
    let caps = Value::Dict(Use::ALL.iter().map(|u| (u.name().to_string(), Value::Bool(found.capabilities.get(*u)))).collect());
    let block = d(vec![
        // THE BASENAME ONLY: an absolute path carries the user name and the home layout into an artifact meant to travel (P7-41 audit, L-1)
        ("tool", s("ffmpeg")),
        ("version", text_or_null(found.version.as_ref())),
        ("version_line", text_or_null(found.version_line.as_ref())),
        ("binary", found.path.as_deref().and_then(|p| p.rsplit('/').next()).filter(|b| !b.is_empty()).map_or(Value::Null, s)),
        ("use", s(use_.name())),
        ("input_sha256", s(&staged.sha256)),
        ("output_sha256", s(&out_sha)),
        ("argv_shape", Value::List(argv_shape(use_, demuxer).iter().map(|t| s(t)).collect())),
        (
            "capability",
            d(vec![("decided_by", Value::List(["-demuxers", "-muxers", "-decoders", "-encoders", "-filters"].iter().map(|f| s(f)).collect())), ("capabilities", caps)]),
        ),
    ]);
    let base = absolute.rsplit('/').next().unwrap_or(absolute);
    let duration = info.movie_duration_s.map_or(Value::Null, Value::Float);
    let doc = d(vec![
        ("iris_version", s(env!("CARGO_PKG_VERSION"))),
        ("kind", s("post-production")),
        ("evidence", Value::Bool(false)),
        ("note", s("a derived file: a recording is never evidence and no verdict reads this one")),
        ("written_at_unix", Value::Float(now_unix())),
        ("derived_from", d(vec![("sha256", s(&staged.sha256)), ("bytes", n(i64::try_from(staged.bytes).unwrap_or(i64::MAX))), ("name", s(&shown(base, 120)))])),
        ("post", Value::List(vec![block.clone()])),
        ("output", d(vec![("sha256", s(&out_sha)), ("bytes", n(i64::try_from(data.len()).unwrap_or(i64::MAX))), ("movie_duration_s", duration.clone())])),
    ]);
    let target = door.out_target(req.out, req.outside_root).unwrap_or_else(|_| req.out.to_string());
    // D-20: the film's name is CLAIMED, never replaced, so a file created since the check above is kept and the answer is the check's own
    if let Some(err) = door.write_out_atomic(req.out, &data, req.outside_root, &[], true) {
        if is_exists_refusal(&err) {
            return result(use_, "refused:out-exists", Some(&exists_reason(&target)));
        }
        return result(use_, "refused:out", Some(&err));
    }
    let wrote_id = fs::symlink_metadata(&target).ok().map(|m| (m.dev(), m.ino()));
    let side = sidecar_path(req.out);
    let body = format!("{}\n", iris_state::json::dumps_indent2(&doc));
    if let Some(err) = door.write_out_atomic(&side, body.as_bytes(), req.outside_root, &[], false) {
        // A derived film whose provenance cannot be written is the lesser file this adapter refuses to make. The name was free when this ran, so what stands there is the file just
        // written, and only that file is removed: if its identity is not the one the write produced, something else took the name and it is left alone.
        let removed = fs::symlink_metadata(&target).is_ok_and(|now| wrote_id.is_some_and(|id| id == (now.dev(), now.ino()))) && fs::remove_file(&target).is_ok();
        return result(
            use_,
            "unverified:sidecar",
            Some(&format!(
                "the film was derived but its sidecar could not be written ({err}), so {}",
                if removed { "the film was removed".to_string() } else { format!("the film at {} must not be shipped without it", shown(&target, 200)) }
            )),
        );
    }
    let mut res = result(use_, ok_state(use_), None);
    let side_target = door.out_target(&side, req.outside_root).unwrap_or_else(|_| side.clone());
    for (key, value) in [
        ("sidecar", s(&side_target)),
        ("bytes", n(i64::try_from(data.len()).unwrap_or(i64::MAX))),
        ("input_sha256", s(&staged.sha256)),
        ("output_sha256", s(&out_sha)),
        ("post", Value::List(vec![block])),
        ("movie_duration_s", duration),
        ("evidence", Value::Bool(false)),
    ] {
        res.insert(key, value);
    }
    let named = door.named_out(req.out, req.outside_root, false, &[]);
    res.insert("out", s(&named.out));
    if named.outside_root {
        res.insert("outside_root", Value::Bool(true));
    }
    if let Some(note) = named.note {
        res.insert("note", s(&note));
    }
    res
}

/// `remux(source, out, outside_root, timeout)`: a `--chunked` take (or any mp4) copied into a progressive mp4 with a real `mvhd` duration. Streams are COPIED, never re-encoded; there is no faststart.
pub fn remux(env: &dyn Env, door: &Door<'_>, req: &Request<'_>, bounds: &Bounds) -> Value {
    run_use(Use::Remux, env, door, req, bounds)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ok_states_are_the_frozen_ones() {
        assert_eq!([Use::Remux, Use::Aac, Use::Loudnorm].map(ok_state), ["remuxed", "transcoded", "normalised"]);
    }

    /// A private directory for a unit test, removed on drop.
    struct Scratch(std::path::PathBuf);
    impl Scratch {
        fn new(tag: &str) -> Scratch {
            static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!("iris-ffstage-{tag}-{}-{}", std::process::id(), NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
            fs::create_dir_all(&dir).unwrap();
            Scratch(dir.canonicalize().unwrap())
        }
        fn path(&self, name: &str) -> std::path::PathBuf {
            self.0.join(name)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn the_judged_file_itself_is_staged_and_hashed_byte_for_byte() {
        let dir = Scratch::new("same");
        let src = dir.path("in.mp4");
        let body: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        fs::write(&src, &body).unwrap();
        let lst = fs::symlink_metadata(&src).unwrap();
        let dest = dir.path("source.bin");
        let staged = stage_input(&src.to_string_lossy(), &lst, &dest, &Bounds::default()).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), body, "the private copy is what was read");
        assert_eq!(staged.sha256, hex(ring::digest::digest(&ring::digest::SHA256, &body).as_ref()), "the hash is of the bytes that were copied");
        assert_eq!((staged.bytes, staged.head.as_slice()), (300_000, &body[..64]));
        assert_eq!(fs::metadata(&dest).unwrap().mode() & 0o777, 0o600);
    }

    #[test]
    fn a_file_that_is_not_the_one_that_was_judged_is_not_staged() {
        let dir = Scratch::new("swapped");
        let (judged, other) = (dir.path("judged.mp4"), dir.path("other.mp4"));
        fs::write(&judged, b"\0\0\0\x18ftypisom").unwrap();
        fs::write(&other, b"\0\0\0\x18ftypisom and more").unwrap();
        // the descriptor opened at `other` is checked against the lstat of `judged`: another file, so another identity
        let lst = fs::symlink_metadata(&judged).unwrap();
        let why = stage_input(&other.to_string_lossy(), &lst, &dir.path("source.bin"), &Bounds::default()).err().expect("a swapped file is refused");
        assert!(why.ends_with("changed while it was being read, so iris did not use it"), "{why}");
        assert!(!dir.path("source.bin").exists(), "nothing was staged");
        // a symbolic link at the path is never followed, even to the very file that was judged
        let link = dir.path("link.mp4");
        std::os::unix::fs::symlink(&judged, &link).unwrap();
        let why = stage_input(&link.to_string_lossy(), &lst, &dir.path("source.bin"), &Bounds::default()).err().expect("a link is refused");
        assert!(why.starts_with("cannot open "), "{why}");
        assert!(!dir.path("source.bin").exists());
    }

    #[test]
    fn a_file_that_grows_past_the_bound_while_it_is_read_is_refused() {
        let dir = Scratch::new("grown");
        let src = dir.path("in.mp4");
        fs::write(&src, vec![7u8; 5000]).unwrap();
        let lst = fs::symlink_metadata(&src).unwrap();
        // the bound is read at call time: here it is lower than the file, which is what a file that grew after its metadata was judged looks like to the read
        let small = Bounds { max_input_bytes: 4096, ..Bounds::default() };
        let why = stage_input(&src.to_string_lossy(), &lst, &dir.path("source.bin"), &small).err().expect("refused");
        assert!(why.ends_with("grew past the 4096 bytes iris will pass to ffmpeg while it was read"), "{why}");
    }

    #[test]
    fn an_input_is_judged_in_the_frozen_order_and_in_its_words() {
        let dir = Scratch::new("judge");
        let b = Bounds::default();
        let why = |raw: &str| match judge_input(raw, &b) {
            Judged::Why(w) => w,
            Judged::Ok(..) => "ok".to_string(),
            Judged::Raised(c) => format!("raised {c}"),
        };
        assert_eq!(why(""), "the input is not a path");
        for raw in ["a\nb", "a\x7fb", "a\0b", "a\x1fb"] {
            assert_eq!(why(raw), "the input name holds a control character (a newline or NUL cannot be a file name iris will hand to a tool)", "{raw:?}");
        }
        assert_eq!(why("-x"), "the input '-x' starts with '-', which a tool would read as an option; name it ./-x");
        assert_eq!(why("-i"), "the input '-i' starts with '-', which a tool would read as an option; name it ./-i");
        let here = |name: &str| dir.path(name).to_string_lossy().into_owned();
        assert_eq!(why(&here("nope.mp4")), format!("no such file: {}", here("nope.mp4")));
        fs::write(dir.path("empty.mp4"), b"").unwrap();
        assert_eq!(why(&here("empty.mp4")), format!("{} is empty", here("empty.mp4")));
        fs::create_dir(dir.path("d.mp4")).unwrap();
        assert_eq!(why(&here("d.mp4")), format!("{} is not a regular file", here("d.mp4")));
        std::os::unix::fs::symlink(dir.path("empty.mp4"), dir.path("l.mp4")).unwrap();
        assert_eq!(why(&here("l.mp4")), format!("{} is a symbolic link, and iris reads the file itself, never where a link points", here("l.mp4")));
        fs::write(dir.path("big.mp4"), vec![0u8; 100]).unwrap();
        let tiny = Bounds { max_input_bytes: 10, ..Bounds::default() };
        assert!(matches!(judge_input(&here("big.mp4"), &tiny), Judged::Why(w) if w == format!("{} is 100 bytes, larger than the 10 iris will pass to ffmpeg", here("big.mp4"))));
        fs::write(dir.path("ok.mp4"), b"x").unwrap();
        assert_eq!(why(&here("ok.mp4")), "ok");
        // a name that is a url, a protocol or a pattern is an ordinary name here: it is never read by ffmpeg
        for odd in ["concat:a|b", "http:/h/x", "file:x", "%d.mp4"] {
            assert_eq!(why(&here(odd)), format!("no such file: {}", here(odd)), "{odd}");
        }
    }

    #[test]
    fn the_sidecar_is_beside_the_film() {
        assert_eq!(sidecar_path("/a/o.mp4"), "/a/o.mp4.json");
    }

    #[test]
    fn a_timeout_is_the_default_unless_it_is_a_finite_positive_number_and_never_past_the_maximum() {
        let b = Bounds::default();
        assert_eq!(timeout_for(&b, None), 300.0);
        for bad in [0.0, -1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(timeout_for(&b, Some(bad)), 300.0, "{bad}");
        }
        assert_eq!(timeout_for(&b, Some(2.5)), 2.5);
        assert_eq!(timeout_for(&b, Some(1e9)), 3600.0);
        // the default itself is NOT clamped (`_timeout_for` returns `USE_TIMEOUT` as it stands)
        let long = Bounds { use_timeout_s: 9000.0, ..Bounds::default() };
        assert_eq!(timeout_for(&long, None), 9000.0);
    }
}
