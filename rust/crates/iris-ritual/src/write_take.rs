//! `recorder._write_take` and what is decided over what it wrote (P8-44 stage 4): the stop of the recorder, the pull of the film out of the browser, the part file the film is assembled
//! in, the faults a take can come to ([`film_fault`]), what the recorder says it did ([`quality`]), and the sidecar that rides beside the film.
//!
//! **Chrome encodes, iris pulls.** I-9: iris authors no encoder or muxer in any language. The compositor's `MediaRecorder` makes the chunks; this module asks it to stop, reads each chunk
//! out as base64, writes the bytes to a part file beside `--out`, and moves the part file into place only once it is whole. It never writes a container byte of its own.
//!
//! **A failed take must not destroy a good one.** The film is assembled beside the target (`.<name>.<random>.part`) and moved in with a rename, the same discipline the state file uses, so a
//! stop that errors, an encoder that produced nothing, or a bound that ran out between the open and the first pull leaves a previous film at the same path untouched.
//!
//! **The chunked take (P8-44 stage 4b):** the chunks a `--chunked` take appended while it ran ([`crate::spool::Spool`]) are carried on from here, into the same part file, and a stop that fails or a
//! pull that is lost after chunks were spooled keeps them as `<out>.partial` (a playable prefix, never at `<out>`, never `recorded`: [`stop_failed`], `prefix_only` below). **What is not here:** the
//! live take's `publish` (P8-46).

use std::io::Write as _;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

use iris_script::pyrepr;
use iris_state::outpath::{self, Door};
use iris_verdict::Value;
use ring::digest;

use crate::mp4::{self, Film};
use crate::recorder::{Plan, MP4_SAMPLE};
use crate::spool::Spool;
use crate::visual::{b64_decode, Scratch};

/// `recorder.MAX_WRITE_SECONDS`, or the literal a conformance build was handed for it (`IRIS_CONFORMANCE_CONSTANT=recorder.MAX_WRITE_SECONDS=0.0`).
pub const MAX_WRITE_SECONDS: f64 = 120.0;
/// `recorder.ONE_BLOB_WARN_BYTES`.
pub const ONE_BLOB_WARN_BYTES: i64 = 64 << 20;
/// `recorder.CHUNKED_HINT_ABOVE_BITRATE`.
pub const CHUNKED_HINT_ABOVE_BITRATE: i64 = 8_000_000;
/// `recorder.MIME`: the Baseline mime type a take asks `MediaRecorder` for.
pub const MIME: &str = "video/mp4;codecs=avc1.42E01E";
/// `recorder.MIME_HIGH`.
pub const MIME_HIGH: &str = "video/mp4;codecs=avc1.640028";

const STOP: &str = include_str!("../../iris-js/assets/recorder/STOP.js");
const PULL: &str = include_str!("../../iris-js/assets/recorder/PULL.js");
const RELEASE: &str = "window.__iris.chunks[%d] = null; 'ok'";

/// `recorder.MAX_WRITE_SECONDS` as this build reads it.
#[must_use]
pub fn max_write_seconds() -> f64 {
    crate::seam::constant("recorder", "MAX_WRITE_SECONDS").and_then(|v| v.trim().parse::<f64>().ok()).unwrap_or(MAX_WRITE_SECONDS)
}

fn s(x: &str) -> Value {
    Value::Str(x.to_string())
}

fn ostr(x: Option<&str>) -> Value {
    x.map_or(Value::Null, s)
}

/// A scratch call's failure in the frozen Python's own words (`visual.Scratch.evaluate` raises `the scratch document threw: <text>`).
pub fn scratch_text(e: &iris_cdp::CdpError) -> String {
    match e {
        iris_cdp::CdpError::Threw(why) => format!("the scratch document threw: {why}"),
        other => crate::oneshot::py_message(other),
    }
}

/// `os.unlink`, never raising: the caller is already reporting a fault.
pub(crate) fn unlink(path: &str) {
    let _ = std::fs::remove_file(path);
}

/// `_partial_destination(final_path, outside_root)`: `Ok(where a truncated prefix may be kept)` or `Err(why)`: `<out>.partial`, judged by the same door as the film and, outside the artifact root,
/// never over a file that is not a film.
pub(crate) fn partial_destination(door: &Door, final_path: &str, outside_root: bool) -> Result<String, String> {
    let dest = format!("{final_path}.partial");
    let (err, resolved, escaped) = door.prepared_out(&dest, false, outside_root, &[]);
    let resolved = resolved.unwrap_or_default();
    let err = match err {
        None if escaped => outpath::overwrite_refusal(&resolved, MP4_SAMPLE),
        other => other,
    };
    match err {
        None => Ok(resolved),
        Some(e) => Err(e),
    }
}

/// `_final_refusal(final_path, outside_root)`: why the film may not be moved onto `final_path` NOW, or `None`: the judgement `open_part` made when the part file was opened, asked again at the rename.
fn final_refusal(door: &Door, final_path: &str, outside_root: bool) -> Option<String> {
    let (err, resolved, escaped) = door.prepared_out(final_path, false, outside_root, &[]);
    let resolved = resolved.unwrap_or_default();
    let mut err = err;
    if err.is_none() && resolved != final_path {
        err = Some(format!("{final_path} now resolves to {resolved}, not to the place the take was opened for"));
    }
    if err.is_none() && escaped {
        err = outpath::overwrite_refusal(&resolved, MP4_SAMPLE);
    }
    err
}

fn random_name() -> String {
    let mut bytes = [0u8; 8];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = std::io::Read::read_exact(&mut f, &mut bytes);
    }
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789_";
    bytes.iter().map(|b| CHARS[*b as usize % CHARS.len()] as char).collect()
}

/// An open part file: its handle, where it is, where it will stand, and whether the film left the artifact root.
pub(crate) struct Part {
    pub(crate) file: std::fs::File,
    pub(crate) temp_path: String,
    pub(crate) final_path: String,
    pub(crate) escaped: bool,
}

/// `_open_part(out_path, outside_root)`: THE ONE PLACE A FILM IS OPENED. `Err(why)` is the `write_error` text.
pub(crate) fn open_part(door: &Door, out_path: &str, outside_root: bool) -> Result<Part, String> {
    let (prep, final_path, escaped) = door.prepared_out(out_path, false, outside_root, &[]);
    if let Some(e) = prep {
        return Err(format!("{out_path}: {e}"));
    }
    let final_path = final_path.unwrap_or_default();
    if escaped {
        if let Some(refusal) = outpath::overwrite_refusal(&final_path, MP4_SAMPLE) {
            return Err(format!("{out_path}: {refusal}"));
        }
    }
    let directory = std::path::Path::new(&final_path).parent().map_or_else(|| ".".to_string(), |p| if p.as_os_str().is_empty() { ".".to_string() } else { p.to_string_lossy().into_owned() });
    let base = std::path::Path::new(&final_path).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let mut last = None;
    for _ in 0..100 {
        let temp_path = format!("{directory}/.{base}.{}.part", random_name());
        match std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&temp_path) {
            Ok(file) => return Ok(Part { file, temp_path, final_path, escaped }),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last = Some((e, temp_path)),
            Err(e) => return Err(format!("{out_path}: {}", outpath::os_error_text(&e, Some(&temp_path)))),
        }
    }
    let (e, p) = last.expect("a hundred collisions leave one");
    Err(format!("{out_path}: {}", outpath::os_error_text(&e, Some(&p))))
}

/// `_one_blob_limit(meta, chunked)`: what to add to a lost pull's reason when a ONE-BLOB film was big enough to be the cause.
fn one_blob_limit(meta: &[Value], chunked: bool) -> String {
    if chunked {
        return String::new();
    }
    let total: i64 = meta.iter().filter_map(|c| if let Some(Value::Int(n)) = c.get("size") { Some(*n) } else { None }).sum();
    if total < ONE_BLOB_WARN_BYTES {
        return String::new();
    }
    format!(
        "; this one-blob film is {:.0} MiB and a single pull has been lost whole at about 75 MiB (measured), so a take this long wants `--chunked`, which pulls it in pieces as it runs",
        total as f64 / f64::from(1u32 << 20)
    )
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

fn num(v: Option<&Value>) -> Option<f64> {
    match v {
        Some(Value::Int(i)) => Some(*i as f64),
        Some(Value::Float(f)) if f.is_finite() => Some(*f),
        _ => None,
    }
}

/// `_write_take(b, comp, out_path, chunked, deadline, outside_root)`: stop the recorder and write the file. `(bytes, detail)`. `deadline_seconds` is the WRITE-OUT'S OWN bound (P6-18,
/// `MAX_WRITE_SECONDS`), counted from now and NOT the steps' deadline: a take that used its steps' time used to find the pull already over. The browser stopping answering is a
/// `browser_error` in the detail (the take's step ledger survives it), never a failure out of here.
/// `_stop_failed(spool, detail)`: `(bytes, detail)` for a recorder that could not be stopped, after the spool's part file is dealt with. Chunks already appended are a playable prefix: kept as
/// `<out>.partial` and NAMED, because a take that stops answering is exactly when a hard kill would have left them, and silently deleting them or leaving them as an unnamed `.part` are the two ways
/// to lose them.
fn stop_failed(door: &Door, spool: Option<&mut Spool>, mut detail: Vec<(String, Value)>) -> (i64, Value) {
    let Some(spool) = spool.filter(|s| s.engaged()) else { return (0, Value::Dict(detail)) };
    let (parts, written) = (spool.parts, spool.written);
    let kept = spool.keep_prefix(door);
    detail.push(("chunks_spooled".into(), Value::Int(parts)));
    detail.push(("chunks_written".into(), Value::Int(parts)));
    detail.push(("empty_chunks".into(), Value::Int(spool.empty)));
    if let Some(kept) = kept {
        detail.push(("partial".into(), Value::Str(kept)));
        return (written, Value::Dict(detail));
    }
    detail.push(("partial_refusal".into(), spool.refusal.as_deref().map_or(Value::Null, s)));
    (0, Value::Dict(detail))
}

#[must_use]
#[allow(clippy::too_many_lines)]
pub fn write_take(door: &Door, comp: &Scratch, out_path: Option<&str>, chunked: bool, deadline_seconds: f64, outside_root: bool, mut spool: Option<&mut Spool>) -> (i64, Value) {
    let started = std::time::Instant::now();
    let left = || deadline_seconds - started.elapsed().as_secs_f64();
    let stop_expr = if crate::seam::forced_is("recorder.stop=throws") { "throw new Error('seam')" } else { STOP };
    let res = match comp.evaluate_within(stop_expr, left().max(1.0)) {
        Ok(v) => v,
        Err(e) => return stop_failed(door, spool, vec![("browser_error".into(), Value::Str(format!("the recorder could not be stopped ({})", scratch_text(&e))))]),
    };
    let stop_forced = crate::seam::forced_is("recorder.stop=did-not-stop");
    let res_ok = matches!(&res, Value::Dict(_)) && !res.get("error").is_some_and(crate::act::truthy);
    if !res_ok || stop_forced {
        let why = match &res {
            Value::Dict(_) => match res.get("error") {
                Some(e) => pyrepr::str_of(e),
                None => "the recorder did not stop".to_string(),
            },
            other => format!("the recorder answered {} rather than a stop result", pyrepr::type_name(other)),
        };
        return stop_failed(door, spool, vec![("error".into(), Value::Str(why))]);
    }
    let meta: Vec<Value> = match res.get("chunks") {
        Some(Value::List(l)) => l.clone(),
        _ => vec![],
    };
    let (mut written, mut parts, mut empty, mut failed) = (0i64, 0i64, 0i64, 0i64);
    let mut spooled = 0i64;
    let mut first = 0usize;
    let mut part: Option<Part> = None;
    let mut sha = digest::Context::new(&digest::SHA256);
    if let Some(sp) = spool.as_deref_mut().filter(|sp| sp.error.is_some()) {
        // THE TAKE'S OWN APPENDS FAILED (the part file could not be opened or written): the same named state the write-out would have reached, and the part file goes with it
        let why = sp.error.clone().unwrap_or_default();
        sp.discard();
        return (0, Value::dict(vec![("write_error".into(), Value::Str(why))]));
    }
    if let Some(sp) = spool.as_deref_mut().filter(|sp| sp.engaged()) {
        // CHUNKS WERE APPENDED WHILE THE TAKE RAN (P6-19): carry on from the next one, into the same part file, whose handle and door-validated names the spool hands over
        part = sp.hand_over();
        first = sp.next;
        (parts, empty, written) = (sp.parts, sp.empty, sp.written);
        spooled = sp.parts;
        // THE HASH CARRIES ON FROM THE SPOOL'S: it has seen every byte appended mid-take (P7-34)
        sha = sp.sha.clone();
    } else if let Some(p) = out_path.filter(|p| !p.is_empty()) {
        // A FAILED TAKE MUST NOT DESTROY A GOOD ONE: see `open_part`
        match open_part(door, p, outside_root) {
            Ok(opened) => part = Some(opened),
            Err(why) => return (0, Value::dict(vec![("write_error".into(), Value::Str(why))])),
        }
    }
    let mut browser_error: Option<String> = None;
    let mut write_failure: Option<String> = None;
    for i in first..meta.len() {
        let left_now = left();
        if left_now <= 0.0 {
            break;
        }
        // the two forced seams of a pull (`recorder.pull=fails`: every chunk reads as lost; `recorder.pull=browser-gone-last`: the browser stops answering on the LAST chunk, after the spool put the others on disk)
        let pulled = if crate::seam::forced_is("recorder.pull=fails") {
            Ok(Value::Null)
        } else if crate::seam::forced_is("recorder.pull=browser-gone-last") && i + 1 == meta.len() {
            Err(iris_cdp::CdpError::Closed("browser closed the pipe (seam pull)".to_string()))
        } else {
            comp.evaluate_within(&PULL.replace("%d", &i.to_string()), left_now)
        };
        let b64 = match pulled {
            Ok(v) => v,
            Err(e) => {
                if left() <= 0.0 {
                    // THE WRITE-OUT'S OWN BOUND RAN OUT DURING THIS PULL: iris's bound and not the browser failing, a truncation
                    break;
                }
                browser_error = Some(format!(
                    "the browser stopped answering while chunk {} of {} was being read out of it ({}){}",
                    i + 1,
                    meta.len(),
                    scratch_text(&e),
                    one_blob_limit(&meta, chunked)
                ));
                break;
            }
        };
        let Value::Str(b64) = b64 else {
            // A FAILED PULL AND AN EMPTY CHUNK ARE DIFFERENT FACTS: the final chunk is legitimately zero bytes whenever anything was delivered before `stop()`; a FileReader error loses a fragment
            failed += 1;
            continue;
        };
        let blob: Vec<u8> = if crate::seam::forced_is("recorder.chunk=not-an-mp4") { b"not an mp4".to_vec() } else { b64_decode(&b64).unwrap_or_default() };
        if blob.is_empty() {
            empty += 1;
            continue;
        }
        parts += 1;
        written += blob.len() as i64;
        if let Some(p) = part.as_mut() {
            if let Err(e) = p.file.write_all(&blob).and_then(|()| p.file.flush()) {
                write_failure = Some(outpath::os_error_text(&e, None));
                break;
            }
            sha.update(&blob);
        }
        // RELEASED as it goes, which is correct and is not what bounds a take
        let _ = comp.evaluate_within(&RELEASE.replace("%d", &i.to_string()), left().max(1.0));
    }
    if let Some(p) = part.as_mut() {
        if let Err(e) = p.file.sync_all().or_else(|_| Ok::<(), std::io::Error>(())).and_then(|()| p.file.flush()) {
            write_failure = write_failure.or(Some(outpath::os_error_text(&e, None)));
        }
    }
    if let Some(why) = write_failure {
        if let Some(p) = &part {
            unlink(&p.temp_path);
        }
        return (0, Value::dict(vec![("write_error".into(), Value::Str(format!("{}: {why}", out_path.unwrap_or(""))))]));
    }
    let (mut kept, mut partial, mut partial_refusal): (Option<String>, Option<String>, Option<String>) = (None, None, None);
    let mut sha_hex: Option<String> = None;
    if let Some(p) = part {
        let mut dest_kept = false;
        // WHOLE OR NOTHING, except that a TRUNCATED film (the write-out's bound ran out before the last chunk) is a playable prefix and is kept, but UNDER ITS OWN NAME `<out>.partial` and never at `<out>`
        // A BROWSER ERROR OVER CHUNKS THE TAKE ALREADY SPOOLED KEEPS THEM (P6-19 review, F2): they are a contiguous run of whole chunks (`failed` is 0, and the loop broke at the pull that failed), the
        // same prefix a hard kill would have left, so a browser that dies on the LAST pull must not delete a film that was entirely on disk. Under its own name, never at `<out>`
        let prefix_only = browser_error.is_some() && spooled > 0;
        if written != 0 && failed == 0 && (browser_error.is_none() || prefix_only) {
            let short = prefix_only || (parts + empty + failed) < meta.len() as i64;
            let mut dest: Option<String> = Some(p.final_path.clone());
            if short {
                match partial_destination(door, &p.final_path, outside_root) {
                    Ok(d) => dest = Some(d),
                    Err(why) => {
                        dest = None;
                        partial_refusal = Some(why);
                    }
                }
            } else if let Some(refusal) = final_refusal(door, &p.final_path, outside_root) {
                unlink(&p.temp_path);
                return (0, Value::dict(vec![("write_error".into(), Value::Str(format!("{}: {refusal}", out_path.unwrap_or(""))))]));
            }
            match dest {
                None => unlink(&p.temp_path),
                Some(d) => match std::fs::rename(&p.temp_path, &d) {
                    Ok(()) => {
                        if short {
                            partial = Some(d);
                        } else {
                            kept = Some(d);
                            dest_kept = true;
                        }
                    }
                    Err(e) => {
                        unlink(&p.temp_path);
                        return (written, Value::dict(vec![("write_error".into(), Value::Str(format!("{}: {}", out_path.unwrap_or(""), outpath::os_error_text_pair(&e, &p.temp_path, &d))))]));
                    }
                },
            }
        } else {
            unlink(&p.temp_path);
        }
        if dest_kept {
            sha_hex = Some(hex(sha.clone().finish().as_ref()));
        }
        let escaped = dest_kept && p.escaped;
        return finish(res, &meta, written, parts, empty, failed, spooled, chunked, kept, partial, partial_refusal, browser_error, escaped, sha_hex);
    }
    finish(res, &meta, written, parts, empty, failed, spooled, chunked, kept, partial, partial_refusal, browser_error, false, sha_hex)
}

#[allow(clippy::too_many_arguments)]
fn finish(
    res: Value,
    meta: &[Value],
    written: i64,
    parts: i64,
    empty: i64,
    failed: i64,
    spooled: i64,
    chunked: bool,
    kept: Option<String>,
    partial: Option<String>,
    partial_refusal: Option<String>,
    browser_error: Option<String>,
    escaped: bool,
    sha_hex: Option<String>,
) -> (i64, Value) {
    let get = |k: &str| res.get(k).cloned().unwrap_or(Value::Null);
    let mime = match res.get("mime") {
        Some(Value::Str(m)) => Value::Str(m.clone()),
        _ => Value::Null,
    };
    let vbps = match num(res.get("vbps")) {
        Some(v) if v > 0.0 => res.get("vbps").cloned().unwrap_or(Value::Null),
        _ => Value::Null,
    };
    let span = match res.get("wall_ms") {
        Some(Value::Int(i)) => Value::Float(crate::measure::py_round(*i as f64 / 1000.0, 3)),
        Some(Value::Float(f)) => Value::Float(crate::measure::py_round(*f / 1000.0, 3)),
        _ => Value::Null,
    };
    let duration_header = if chunked {
        "absent (chunked): players report the wrong length; the sidecar's film_seconds is the true duration; the chunks were appended to disk as the take ran, so a hard kill would have left a playable prefix"
    } else {
        "present (one blob at stop): players report the correct length, and a hard kill loses the take"
    };
    let detail = Value::dict(vec![
        ("kept".into(), kept.as_deref().map_or(Value::Null, s)),
        ("partial".into(), partial.as_deref().map_or(Value::Null, s)),
        ("partial_refusal".into(), partial_refusal.as_deref().map_or(Value::Null, s)),
        ("browser_error".into(), browser_error.as_deref().map_or(Value::Null, s)),
        ("escaped".into(), Value::Bool(escaped)),
        ("chunk_count".into(), Value::Int(meta.len() as i64)),
        ("chunks_written".into(), Value::Int(parts)),
        ("chunks_spooled".into(), Value::Int(spooled)),
        ("chunk_sizes".into(), Value::List(meta.iter().map(|c| c.get("size").cloned().unwrap_or(Value::Null)).collect())),
        ("empty_chunks".into(), Value::Int(empty)),
        ("failed_pulls".into(), Value::Int(failed)),
        ("compositor_drawn".into(), get("drawn")),
        ("compositor_decoded".into(), get("decoded")),
        ("compositor_stale".into(), get("stale")),
        ("compositor_errors".into(), get("errors")),
        ("compositor_zooms".into(), get("zooms")),
        ("compositor_cursor_positions".into(), get("cursor_positions")),
        ("compositor_cards".into(), get("cards")),
        ("compositor_shields".into(), get("shields")),
        ("compositor_captions".into(), get("captions")),
        ("recorder_mime_type".into(), mime),
        ("mime_type_requested".into(), s(MIME)),
        ("recorder_video_bits_per_second".into(), vbps),
        ("sha256".into(), if kept.is_some() { sha_hex.as_deref().map_or(Value::Null, s) } else { Value::Null }),
        ("recorder_span_seconds".into(), span),
        ("duration_header".into(), s(duration_header)),
    ]);
    (written, detail)
}

fn dget<'a>(detail: &'a Value, k: &str) -> Option<&'a Value> {
    detail.get(k).filter(|v| !matches!(v, Value::Null))
}

fn dstr<'a>(detail: &'a Value, k: &str) -> Option<&'a str> {
    dget(detail, k).and_then(Value::as_str).filter(|v| !v.is_empty())
}

fn dint(detail: &Value, k: &str) -> Option<i64> {
    match dget(detail, k) {
        Some(Value::Int(i)) => Some(*i),
        _ => None,
    }
}

/// `_spooled_tail(detail, written, nothing)`: the sentence for what a failed write-out did with chunks already spooled: the partial it kept and where, why it could not keep one, or `nothing`.
fn spooled_tail(detail: &Value, written: i64, nothing: &str) -> String {
    if let Some(partial) = dstr(detail, "partial") {
        let reached = dint(detail, "chunks_written").unwrap_or(0) + dint(detail, "empty_chunks").unwrap_or(0);
        let declared = dint(detail, "chunk_count").filter(|d| *d != 0);
        let which = match declared {
            Some(d) => format!("{reached} of {d} chunk(s)"),
            None => format!("{reached} chunk(s)"),
        };
        return format!("A PARTIAL file of {written} byte(s) ({which}) that were appended while the take ran was kept at {partial}, never at the film's own name; it is not the take's film and is not `recorded`.");
    }
    if let Some(r) = dstr(detail, "partial_refusal") {
        return format!("The chunks already appended while the take ran could not be kept ({r}), so no file was written.");
    }
    nothing.to_string()
}

/// `_film_fault(out, written, detail, container)`: `(state, reason)` when the take produced no film it can stand behind, `None` when there is nothing wrong (which includes `--out ""`: an empty
/// path is not a request to write anywhere, so no file is not a FAULT there; it is still not `recorded`).
#[must_use]
pub fn film_fault(out: Option<&str>, written: i64, detail: &Value, container: Option<&Film>) -> Option<(String, String)> {
    let out = out.filter(|o| !o.is_empty());
    if let Some(w) = dstr(detail, "write_error") {
        return Some(("refused:out".to_string(), format!("the take ran but iris could not write the film: {w}. No file was left behind.")));
    }
    if let Some(e) = dstr(detail, "error") {
        return Some(("unverified:encoder".to_string(), format!("the take ran and the recorder did not stop cleanly ({e}), so no film was produced. {}", spooled_tail(detail, written, "No file was written."))));
    }
    if let Some(e) = dstr(detail, "browser_error") {
        return Some(("unverified:record".to_string(), format!("the take ran but the film was lost: {e}. {} The step ledger is whole and rides on this result.", spooled_tail(detail, written, "No film was kept."))));
    }
    out?;
    if let Some(f) = dint(detail, "failed_pulls").filter(|f| *f != 0) {
        return Some(("unverified:encoder".to_string(), format!("{f} of {} fragment(s) could not be read out of the browser, so the film would have a hole in it. Nothing was written.", dint(detail, "chunk_count").unwrap_or(0))));
    }
    if let Some(declared) = dint(detail, "chunk_count") {
        let reached = dint(detail, "chunks_written").unwrap_or(0) + dint(detail, "empty_chunks").unwrap_or(0) + dint(detail, "failed_pulls").unwrap_or(0);
        if reached < declared {
            let kept_path = dstr(detail, "partial").or_else(|| dstr(detail, "kept"));
            let tail = match kept_path {
                Some(k) => format!("A PARTIAL file of {written} byte(s) was kept at {k}, never at the film's own name; it is not the take's film and is not `recorded`."),
                None => format!(
                    "Nothing was written{}, and any file already at that path is untouched.",
                    dstr(detail, "partial_refusal").map_or(String::new(), |r| format!(" (the prefix could not be kept: {r})"))
                ),
            };
            return Some(("unverified:encoder".to_string(), format!("the film is truncated at chunk {reached} of {declared}: the write-out's bound ran out before the rest could be read out of the browser. {tail}")));
        }
    }
    if written == 0 {
        return Some((
            "unverified:encoder".to_string(),
            format!(
                "the take ran and the encoder produced no bytes at all ({} chunk(s), {} empty), so there is no film. Nothing was written, and any file already at that path is untouched.",
                dint(detail, "chunk_count").unwrap_or(0),
                dint(detail, "empty_chunks").unwrap_or(0)
            ),
        ));
    }
    if dget(detail, "kept").is_none() {
        return Some(("unverified:encoder".to_string(), format!("the take ran and produced {written} byte(s) that iris could not move into place, so no film was kept.")));
    }
    if let Some(c) = container {
        if c.ok && c.samples == 0 {
            // A FILM WITH NO SAMPLES IN IT IS NOT A FILM
            return Some(("unverified:container".to_string(), format!("the take wrote {written} byte(s) and the file holds no frames at all ({} fragment(s), {} sample(s)): that is a header, not a film.", c.fragments, c.samples)));
        }
        if c.complete == Some(false) {
            // A FILE THAT DOES NOT PARSE IS NOT A FILM, whatever its byte count says. `is False`, NOT `not ...`: `complete` is None when iris did not CHECK
            let why = c.incomplete_reason.as_deref().filter(|r| !r.is_empty()).or(c.error.as_deref().filter(|r| !r.is_empty())).unwrap_or("the box tree is incomplete");
            return Some(("unverified:container".to_string(), format!("the take wrote {written} byte(s) and the file does not hold together: {why}. Bytes on disk are not a film, and iris will not call one recorded on a byte count.")));
        }
    }
    None
}

/// `_arrived(detail)`: frames the COMPOSITOR says arrived (`decoded + stale + errors`), or `None` if it gave no count.
#[must_use]
pub fn arrived(detail: &Value) -> Option<i64> {
    let Some(Value::Int(decoded)) = detail.get("compositor_decoded") else { return None };
    let rest: i64 = ["compositor_stale", "compositor_errors"].iter().filter_map(|k| if let Some(Value::Int(n)) = detail.get(k) { Some(*n) } else { None }).sum();
    Some(decoded + rest)
}

/// `_container_summary(container)`: the few fields a caller acts on, not the whole box tree.
#[must_use]
pub fn container_summary(c: Option<&Film>) -> Value {
    let Some(c) = c else { return Value::Null };
    let all = c.to_value();
    Value::dict(
        [
            "ok",
            "complete",
            "incomplete_reason",
            "brand",
            "sample_entry",
            "track_width",
            "track_height",
            "movie_duration_s",
            "duration_from_samples_s",
            "fps_from_samples",
            "constant_frame_duration",
            "fragments",
            "samples",
            "size_bytes",
            "avc_profile",
            "avc_level",
        ]
        .iter()
        .map(|k| ((*k).to_string(), all.get(k).cloned().unwrap_or(Value::Null)))
        .collect(),
    )
}

/// `_AVC1.search(read_mime)`: the two hex digits after `avc1.`, if any.
fn avc1_profile(mime: &str) -> Option<i64> {
    let at = mime.find("avc1.")?;
    let hex = mime.get(at + 5..at + 7)?;
    i64::from_str_radix(hex, 16).ok().filter(|_| hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// `_quality(cfg, detail, container, written)`: what the recorder reports it did, beside what was asked (P7-35). Claims no verdict. Every field says where it came from.
#[must_use]
pub fn quality(plan: &Plan, detail: &Value, container: Option<&Film>, written: i64) -> Value {
    let asked_mime = if plan.high_profile { MIME_HIGH } else { MIME };
    let read_mime = dstr(detail, "recorder_mime_type");
    let mut vbps = dget(detail, "recorder_video_bits_per_second").cloned();
    let vbps_source: Option<&str> = if vbps.is_some() {
        Some("recorder read-back")
    } else if let Some(b) = plan.bitrate.filter(|b| *b != 0) {
        vbps = Some(Value::Int(b));
        Some("requested (the recorder did not read it back)")
    } else {
        None
    };
    let container_avc = container.and_then(|c| c.avc_profile);
    let mut avc: Option<i64> = container_avc.map(i64::from);
    let mut avc_source: Option<&str> = container_avc.map(|_| "container avcC");
    let from_mime = read_mime.and_then(avc1_profile);
    if avc_source.is_none() {
        avc = from_mime;
        avc_source = from_mime.map(|_| "recorder mimeType read-back");
    }
    let seconds = num(detail.get("recorder_span_seconds"));
    let kept = dget(detail, "kept").is_some();
    let achieved = match seconds {
        Some(sec) if kept && written != 0 && sec > 0.0 => Value::Int((written as f64 * 8.0 / sec).round_ties_even() as i64),
        _ => Value::Null,
    };
    let mut note = String::from("`video_bits_per_second` is the recorder's setting and `achieved_bits_per_second` (the kept file's bytes over the film's seconds) is not the setting: the real-time encoder does not spend what it is asked (below the ask on a quiet or dense page, above it on fully changing content)");
    if plan.bitrate.is_some_and(|b| b > CHUNKED_HINT_ABOVE_BITRATE) && !plan.chunked {
        note.push_str("; at this bit rate a one-blob take (without `--chunked`) can be lost whole at about 75 MiB (measured), which is roughly 20 to 40 s at 16 Mbps: use `--chunked` for a longer take");
    }
    if let (Some(fm), Some("container avcC"), Some(a)) = (from_mime, avc_source, avc) {
        if fm != a {
            note.push_str(&format!("; the container's profile {a} and the recorder's label {} DISAGREE, and the container is the file", read_mime.unwrap_or("")));
        }
    }
    Value::dict(vec![
        ("profile_requested".into(), s(if plan.high_profile { "high" } else { "baseline" })),
        ("mime_type_requested".into(), s(asked_mime)),
        ("mime_type".into(), ostr(read_mime)),
        ("avc_profile".into(), avc.map_or(Value::Null, Value::Int)),
        ("avc_profile_source".into(), ostr(avc_source)),
        ("avc_level".into(), if avc_source == Some("container avcC") { container.and_then(|c| c.avc_level).map_or(Value::Null, |l| Value::Int(i64::from(l))) } else { Value::Null }),
        ("bitrate_requested".into(), plan.bitrate.map_or(Value::Null, Value::Int)),
        ("bitrate_source".into(), s(if plan.bitrate.is_some_and(|b| b != 0) { "requested" } else { "recorder default" })),
        ("video_bits_per_second".into(), vbps.unwrap_or(Value::Null)),
        ("video_bits_per_second_source".into(), ostr(vbps_source)),
        ("achieved_bits_per_second".into(), achieved),
        ("note".into(), Value::Str(note)),
    ])
}

/// `mp4.read(detail["kept"])` for the film this take kept.
#[must_use]
pub fn read_kept(detail: &Value) -> Option<Film> {
    dstr(detail, "kept").map(mp4::read)
}

// -- the sidecar and the files a later take can strand ------------------------------------------------------------------

const LOST_LEDGER_MAX_BYTES: u64 = 8 * 1024 * 1024;
const VTT_MAX_BYTES: u64 = 8 * 1024 * 1024;
const STILL_SIDECAR_MAX: u64 = 32 * 1024 * 1024;
/// `stills.COUNT_MAX` (`timeline_schema.STILLS_MAX`, 64), read from the screenplay's own constant so the two cannot drift.
const STILLS_COUNT_MAX: usize = iris_script::screenplay::STILLS_MAX;
/// `stills.PNG_BYTES_MAX` (`timeline_schema.STILL_BYTES_MAX`, 24 MiB).
const STILL_PNG_BYTES_MAX: u64 = iris_script::screenplay::STILL_BYTES_MAX;

fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}

/// `_remove_stale_lost_ledger(kept)`: remove `<kept>.lost.json` when it is iris's own lost-film ledger, by shape. Never fails.
pub fn remove_stale_lost_ledger(kept: &str) -> bool {
    let ledger = format!("{kept}.lost.json");
    let run = || -> Option<bool> {
        let st = std::fs::symlink_metadata(&ledger).ok()?;
        if !st.file_type().is_file() || st.nlink() > 1 || st.len() > LOST_LEDGER_MAX_BYTES {
            return Some(false);
        }
        let mut raw = Vec::new();
        std::io::Read::read_to_end(&mut std::io::Read::take(std::fs::File::open(&ledger).ok()?, LOST_LEDGER_MAX_BYTES + 1), &mut raw).ok()?;
        let doc = iris_state::json::loads_probe(&raw).ok()?;
        let take = doc.get("take")?;
        let film_state = take.get("film_state").and_then(Value::as_str)?;
        if film_state == "recorded" || doc.get("iris_version").is_none() || doc.get("steps").is_none() || doc.get("file").is_none() {
            return Some(false);
        }
        let current = std::fs::symlink_metadata(&ledger).ok()?;
        if !same_file(&st, &current) {
            return Some(false);
        }
        std::fs::remove_file(&ledger).ok()?;
        Some(true)
    };
    run().unwrap_or(false)
}

/// `_vtt_path(kept)`: `<kept without its extension>.vtt`, or `None` where that would be the film's own name.
#[must_use]
pub fn vtt_path(kept: &str) -> Option<String> {
    let name_at = kept.rfind('/').map_or(0, |i| i + 1);
    let stem_end = match kept[name_at..].rfind('.') {
        Some(0) | None => kept.len(),
        Some(i) => name_at + i,
    };
    let target = format!("{}.vtt", &kept[..stem_end]);
    (target != kept).then_some(target)
}

/// `_remove_stale_vtt(target)`: remove `target` when it is iris's own WebVTT file, by shape. Never fails; true if it did.
pub fn remove_stale_vtt(target: &str) -> bool {
    let run = || -> Option<bool> {
        let st = std::fs::symlink_metadata(target).ok()?;
        if !st.file_type().is_file() || st.nlink() > 1 || st.len() > VTT_MAX_BYTES || st.len() < outpath::VTT_HEAD.len() as u64 {
            return Some(false);
        }
        let mut head = vec![0u8; 64];
        let n = std::io::Read::read(&mut std::fs::File::open(target).ok()?, &mut head).ok()?;
        head.truncate(n);
        if outpath::artifact_kind(&head) != Some("vtt") {
            return Some(false);
        }
        let again = std::fs::symlink_metadata(target).ok()?;
        if !same_file(&st, &again) {
            return Some(false);
        }
        std::fs::remove_file(target).ok()?;
        Some(true)
    };
    run().unwrap_or(false)
}

/// `_store_vtt(kept, timeline, outside_root, refuse)`: write `<kept stem>.vtt` from the timeline's captions through the one out-path door. `(path, block)`: `path` is the file written, `block` is what
/// the sidecar's `vtt` key holds. It never fails out (the film stands, the verdict is decided).
///
/// NO CUE, NO FILE: a take whose captions had no film times (or one run with `--no-direction`, which draws none) writes no empty `.vtt`, and an earlier take's file of iris's own beside this film is
/// removed then, by shape, because its cues describe a film that is gone. `refuse` (a sentence) writes nothing and only removes the stale file: the film kept at `kept` is a faulty one.
#[must_use]
pub fn store_vtt(door: &Door, kept: &str, timeline: &Value, outside_root: bool, refuse: Option<&str>) -> (Option<String>, Value) {
    let (found, omitted) = crate::vtt::cues(timeline);
    let mut block = Value::dict(vec![
        ("path".into(), Value::Null),
        ("cues".into(), Value::Int(found.len() as i64)),
        ("omitted".into(), Value::List(omitted)),
        ("reason".into(), Value::Null),
        ("removed_stale".into(), Value::Bool(false)),
        ("derived_from".into(), s(crate::vtt::DERIVED_FROM)),
    ]);
    let Some(target) = vtt_path(kept) else {
        block.insert("reason", Value::Str(format!("the film is itself called {kept}, which a caption file must not replace")));
        return (None, block);
    };
    if let Some(r) = refuse {
        block.insert("reason", Value::Str(r.to_string()));
    } else if found.is_empty() {
        block.insert("reason", Value::Str("no caption has a start and an end on the film's clock (a take with no caption, or run with --no-direction, has none)".to_string()));
    } else {
        let body = crate::vtt::webvtt(timeline);
        match door.write_out_atomic(&target, body.as_bytes(), outside_root, &[], false) {
            None => {
                block.insert("path", Value::Str(target.clone()));
                return (Some(target), block);
            }
            Some(err) => block.insert("reason", Value::Str(err)),
        }
    }
    block.insert("removed_stale", Value::Bool(remove_stale_vtt(&target)));
    (None, block)
}

/// `stills.dir_name(film_name)`.
fn stills_dir_name(film: &str) -> String {
    format!("{film}.stills")
}

/// `timeline_schema.STILL_PATH`: `^[^/\\\x00]{1,255}\.stills/[0-9]{2,}-[A-Za-z0-9_-]{0,48}\.png$`.
fn still_path_shaped(p: &str) -> bool {
    let Some((dir, file)) = p.split_once('/') else { return false };
    if file.contains('/') || p.ends_with('\n') {
        return false;
    }
    let Some(name) = dir.strip_suffix(".stills") else { return false };
    let name_ok = !name.is_empty() && name.chars().count() <= 255 && !name.contains(['\\', '\0']);
    let Some(body) = file.strip_suffix(".png") else { return false };
    let digits = body.bytes().take_while(u8::is_ascii_digit).count();
    let Some(rest) = body[digits..].strip_prefix('-') else { return false };
    name_ok && digits >= 2 && rest.len() <= 48 && rest.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}

/// `_earlier_stills(kept)`: `{relative path: sha256}` of the stills the sidecar an EARLIER take left beside `kept` lists. A sidecar that is missing, not a regular single-link file, too big or not JSON
/// is no record at all (nothing is removed).
fn earlier_stills(kept: &str) -> Vec<(String, String)> {
    let sidecar = format!("{kept}.json");
    let read = || -> Option<Vec<(String, String)>> {
        let st = std::fs::symlink_metadata(&sidecar).ok()?;
        if !st.file_type().is_file() || st.nlink() > 1 || st.len() > STILL_SIDECAR_MAX {
            return None;
        }
        let mut raw = Vec::new();
        std::io::Read::read_to_end(&mut std::io::Read::take(std::fs::File::open(&sidecar).ok()?, STILL_SIDECAR_MAX + 1), &mut raw).ok()?;
        let doc = iris_state::json::loads_probe(&raw).ok()?;
        let Some(Value::List(rows)) = doc.get("timeline").and_then(|t| t.get("steps")) else { return None };
        let base = kept.rsplit('/').next().unwrap_or(kept);
        let prefix = format!("{}/", stills_dir_name(base));
        let mut found: Vec<(String, String)> = Vec::new();
        for row in rows {
            if found.len() >= STILLS_COUNT_MAX {
                break;
            }
            let Some(still @ Value::Dict(_)) = row.get("still") else { continue };
            let (Some(rel), Some(sha)) = (still.get("path").and_then(Value::as_str), still.get("sha256").and_then(Value::as_str)) else { continue };
            if rel.starts_with(&prefix) && still_path_shaped(rel) && sha.chars().count() == 64 {
                // The oracle's `found[rel] = sha`: a repeated path keeps its first place and takes the LAST hash.
                match found.iter_mut().find(|(r, _)| r == rel) {
                    Some(slot) => slot.1 = sha.to_string(),
                    None => found.push((rel.to_string(), sha.to_string())),
                }
            }
        }
        Some(found)
    };
    read().unwrap_or_default()
}

/// `_remove_stale_still(film_dir, rel, sha)`: remove the earlier take's still at `film_dir/rel` when it is STILL that file. Never fails.
fn remove_stale_still(film_dir: &str, rel: &str, sha: &str) -> bool {
    let target = if film_dir.is_empty() { rel.to_string() } else { format!("{film_dir}/{rel}") };
    let run = || -> Option<bool> {
        let parent = std::path::Path::new(&target).parent()?;
        if !std::fs::symlink_metadata(parent).ok()?.file_type().is_dir() {
            return Some(false);
        }
        let st = std::fs::symlink_metadata(&target).ok()?;
        if !st.file_type().is_file() || st.nlink() > 1 || st.len() > STILL_PNG_BYTES_MAX {
            return Some(false);
        }
        let mut ctx = digest::Context::new(&digest::SHA256);
        let mut f = std::fs::File::open(&target).ok()?;
        let mut buf = vec![0u8; 1 << 20];
        loop {
            let n = std::io::Read::read(&mut f, &mut buf).ok()?;
            if n == 0 {
                break;
            }
            ctx.update(&buf[..n]);
        }
        if hex(ctx.finish().as_ref()) != sha || !same_file(&st, &std::fs::symlink_metadata(&target).ok()?) {
            return Some(false);
        }
        std::fs::remove_file(&target).ok()?;
        Some(true)
    };
    run().unwrap_or(false)
}

/// `_store_stills(kept, timeline, shots, outside_root, refuse)`: write the pictures a take captured beside the film it kept, and index them (P7-39).
///
/// `(directory, block)`: `directory` is `<kept>.stills` when at least one picture was written, else `None`; `block` is what the result's and the sidecar's `stills` key hold, or `null` where nothing was asked
/// and nothing stale was removed. It NEVER FAILS (the film stands, the verdict is decided) and it ALWAYS leaves the timeline whole: every row that asked has either a `still` with its `path`, relative to the
/// film's own directory, or `still: null` and a `still_reason`. The bytes go through the one out-path door (`write_out_atomic`: a temp beside the target, `fsync`, rename, 0600, contained like every out path),
/// and each write is judged first by `overwrite_refusal`, so a file at one of iris's names that is not a PNG is never replaced.
///
/// `refuse` (a sentence) writes nothing: the take kept no film (`--out ""`), the film was lost, partial or faulty. Every row that asked is nulled with that reason. An EARLIER take's pictures for this film
/// path are removed whenever a film is kept at it (`kept` given), because they describe a film that is gone, and only those the earlier sidecar lists that are still byte for byte what it wrote.
pub fn store_stills(door: &Door, kept: Option<&str>, timeline: &mut Value, shots: &mut std::collections::HashMap<i64, crate::film_timeline::StillRec>, outside_root: bool, refuse: Option<&str>) -> (Option<String>, Value) {
    let kept = kept.filter(|k| !k.is_empty());
    let asked_at: Vec<usize> = match timeline.get("steps") {
        Some(Value::List(rows)) => rows
            .iter()
            .enumerate()
            .filter(|(_, r)| matches!(r, Value::Dict(_)) && (r.get("still").is_some_and(|v| !matches!(v, Value::Null)) || r.get("still_reason").is_some_and(|v| !matches!(v, Value::Null))))
            .map(|(i, _)| i)
            .collect(),
        _ => vec![],
    };
    let mut removed: Vec<String> = Vec::new();
    let mut written: Vec<String> = Vec::new();
    let mut wrote_bytes: i64 = 0;
    let mut reason: Option<String> = refuse.map(str::to_string);
    let film_dir = kept.and_then(|k| std::path::Path::new(k).parent().map(|p| p.to_string_lossy().into_owned())).unwrap_or_default();
    let base = kept.map(|k| k.rsplit('/').next().unwrap_or(k).to_string());
    let stills_dir: Option<String> = base.as_deref().map(|b| if film_dir.is_empty() { stills_dir_name(b) } else { format!("{film_dir}/{}", stills_dir_name(b)) });
    if let Value::Dict(items) = timeline {
        if let Some((_, Value::List(rows))) = items.iter_mut().find(|(k, _)| k == "steps") {
            for &i in &asked_at {
                let row = &mut rows[i];
                let Some(still) = row.get("still").filter(|v| matches!(v, Value::Dict(_))).cloned() else { continue };
                let n = match row.get("n") {
                    Some(Value::Int(n)) => *n,
                    _ => 0,
                };
                let png: Option<Vec<u8>> = shots.get(&n).and_then(|r| r.png.clone()).filter(|p| !p.is_empty());
                let mut why: Option<String> = refuse.map(str::to_string);
                if why.is_none() && !(kept.is_some() && png.is_some()) {
                    why = Some("no picture was held for this step".to_string());
                }
                let mut rel = String::new();
                if why.is_none() {
                    let png = png.as_deref().unwrap_or(&[]);
                    rel = format!("{}/{}", stills_dir_name(base.as_deref().unwrap_or("")), crate::stills::file_name(n, row.get("id").and_then(Value::as_str)));
                    let target = if film_dir.is_empty() { rel.clone() } else { format!("{}/{rel}", film_dir.trim_end_matches('/')) };
                    why = iris_state::outpath::overwrite_refusal(&target, png).or_else(|| door.write_out_atomic(&target, png, outside_root, &[], false));
                }
                if let Some(why) = why {
                    row.insert("still", Value::Null);
                    row.insert("still_reason", Value::Str(why));
                    continue;
                }
                let mut still = still;
                still.insert("path", Value::Str(rel.clone()));
                row.insert("still", still);
                wrote_bytes += png.as_ref().map_or(0, |p| p.len() as i64);
                if !written.contains(&rel) {
                    written.push(rel);
                }
            }
        }
    }
    if let Some(k) = kept {
        for (rel, sha) in earlier_stills(k) {
            if !written.contains(&rel) && remove_stale_still(&film_dir, &rel, &sha) {
                removed.push(rel);
            }
        }
        if !removed.is_empty() {
            if let Some(dir) = &stills_dir {
                let _ = std::fs::remove_dir(dir);   // only if the earlier take's were all it held
            }
        }
    }
    for rec in shots.values_mut() {
        rec.png = None;   // the bytes are on disk or dropped: free the memory
    }
    if !written.is_empty() {
        reason = None;
    } else if reason.is_none() && !asked_at.is_empty() {
        reason = Some("no still was written (steps[].still_reason says why)".to_string());
    }
    if asked_at.is_empty() && removed.is_empty() {
        return (None, Value::Null);
    }
    let block = Value::dict(vec![
        ("dir".into(), if written.is_empty() { Value::Null } else { stills_dir.as_deref().map_or(Value::Null, s) }),
        ("count".into(), Value::Int(written.len() as i64)),
        ("bytes".into(), Value::Int(wrote_bytes)),
        ("requested".into(), Value::Int(asked_at.len() as i64)),
        ("reason".into(), ostr(reason.as_deref())),
        ("removed_stale".into(), Value::List(removed.iter().map(|r| s(r)).collect())),
        ("evidence".into(), Value::Bool(false)),
        ("derived_from".into(), s(crate::stills::DERIVED_FROM)),
    ]);
    (if written.is_empty() { None } else { stills_dir }, block)
}

/// `_store_sidecar(out, payload, outside_root, lost)`: write the sidecar through the one out-path door, ATOMICALLY. `Ok(path)` or `Err(why)`; it never fails out: the take's verdict is decided.
pub fn store_sidecar(door: &Door, out: &str, payload: &Value, outside_root: bool, lost: bool) -> Result<String, String> {
    let sidecar = format!("{out}{}", if lost { ".lost.json" } else { ".json" });
    let body = iris_state::json::dumps_indent2(&iris_verdict::userinfo::seal_value(payload));
    match door.write_out_atomic(&sidecar, body.as_bytes(), outside_root, &[], false) {
        None => Ok(sidecar),
        Some(err) => Err(err),
    }
}

/// `_allow_hosts_policy(head)`: the sentence that says which setting decided the resolver rule, from what is TRUE.
fn allow_hosts_policy(head: &Value) -> String {
    let list = |k: &str| -> Vec<String> {
        match head.get(k) {
            Some(Value::List(l)) => l.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
            _ => vec![],
        }
    };
    let hosts = list("allow_hosts").join(", ");
    let all = head.get("allow_all_hosts") == Some(&Value::Bool(true));
    if all {
        if hosts.is_empty() {
            return "allow_all_hosts is on: no blackhole was applied".to_string();
        }
        return format!("allow_all_hosts is on and WINS: no blackhole was applied, so allow_hosts ({hosts}) was moot");
    }
    if hosts.is_empty() {
        return "no host was allowed past the blackhole".to_string();
    }
    let mut said = format!("the blackhole was widened for: {hosts}");
    let file = list("file_hosts");
    if !file.is_empty() {
        said.push_str(&format!(" (hosts a local profile file declared, which iris has not reviewed: {})", file.join(", ")));
    }
    if head.get("isolation").and_then(Value::as_str) == Some("widened-to-internal") {
        said.push_str(" (INTERNAL host(s) allowed: the page could reach services on this machine or network under that name)");
    }
    said
}

/// What `_write_sidecar` is given beyond the result: everything is a value the take already holds.
pub struct SidecarIn<'a> {
    pub out: &'a str,
    pub doc: &'a Value,
    pub resolved: &'a str,
    pub steps: &'a [Value],
    pub report: &'a crate::relay::Report,
    pub detail: &'a Value,
    pub relay: &'a crate::relay::Relay,
    pub pacing: &'a [Value],
    pub direction: Value,
    pub head: Value,
    pub container: Option<&'a Film>,
    pub outside_root: bool,
    pub lost: bool,
    pub timeline: &'a Value,
    pub arrived: Option<i64>,
    pub quality: &'a Value,
    pub vtt: Value,
    pub variant: Value,
    pub stills: Value,
    pub recorded_at_unix: f64,
}

fn list_of(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::List(l)) => l.iter().filter_map(|x| x.as_str().map(str::to_string)).collect(),
        _ => vec![],
    }
}

/// `_hostlist.sources(head["allow_hosts"], head["file_hosts"], head["call_hosts"])`: `{host: "file" | "call" | "shipped"}`, an OBJECT in list order (a Python dict;
/// a repeated host keeps its first position), never a list of pairs.
fn allow_host_sources(head: &Value) -> Value {
    let allow_hosts = list_of(head.get("allow_hosts"));
    let file_hosts = list_of(head.get("file_hosts"));
    let call_hosts = list_of(head.get("call_hosts"));
    Value::dict(
        iris_session::hostlist::sources(&allow_hosts, &file_hosts, Some(&call_hosts))
            .into_iter()
            .map(|(h, src)| (h, Value::Str(src.to_string())))
            .collect(),
    )
}

/// `_write_sidecar(...)`: `<out>.json` beside the film. `Ok(Some(path))`, `Ok(None)` when there is no film path to hang one on, or `Err(why)`. THREE CLOCKS, and the top-level `clock` field says which field is on which; NO NOMINAL FPS IS CLAIMED
/// (every take measured is variable-rate, so the honest fields are a measured mean and the dark stretches).
#[allow(clippy::too_many_lines)]
pub fn write_sidecar(door: &Door, i: &SidecarIn) -> Result<Option<String>, String> {
    if i.out.is_empty() {
        // `if not out: return None, None`: no film path, no sidecar, and nothing to say about it
        return Ok(None);
    }
    let head = &i.head;
    let report = i.report;
    let pace_of = |n: i64, key: &str| -> Value {
        usize::try_from(n - 1).ok().and_then(|ix| i.pacing.get(ix)).and_then(|row| row.get(key)).cloned().unwrap_or(Value::Null)
    };
    let steps: Vec<Value> = i
        .steps
        .iter()
        .map(|st| {
            let n = if let Some(Value::Int(n)) = st.get("n") { *n } else { 0 };
            let mut row = st.clone();
            row.insert("dwell", pace_of(n, "dwell"));
            row.insert("dwell_source", pace_of(n, "dwell_source"));
            row.insert("pace", pace_of(n, "pace"));
            row.insert("pace_source", pace_of(n, "pace_source"));
            row
        })
        .collect();
    let allow_all = head.get("allow_all_hosts") == Some(&Value::Bool(true));
    let allow_hosts = list_of(head.get("allow_hosts"));
    let sources = allow_host_sources(head);
    let (pairs, pair_count) = i.relay.clock_sample();
    let fl = |x: Option<f64>| x.map_or(Value::Null, Value::Float);
    let clock = |basis: &str, origin: &str, unit: &str, fields: &[&str], note: Option<&str>| -> Value {
        let mut d = Value::dict(vec![("basis".into(), s(basis)), ("origin".into(), s(origin)), ("unit".into(), s(unit)), ("fields".into(), Value::List(fields.iter().map(|f| s(f)).collect()))]);
        if let Some(n) = note {
            d.insert("note", s(n));
        }
        d
    };
    let payload = Value::dict(vec![
        ("iris_version".into(), s(crate::baseline::PYTHON_IRIS_VERSION)),
        ("screenplay".into(), s(i.resolved)),
        ("recorded_at_unix".into(), Value::Float(i.recorded_at_unix)),
        (
            "clock".into(),
            Value::dict(vec![
                (
                    "film_time".into(),
                    clock("compositor", "MediaRecorder.start() in the compositor document (__iris.t0)", "seconds", &["timeline.steps[].start", "timeline.steps[].end", "film.seconds", "file.recorder_span_seconds"], None),
                ),
                (
                    "host_monotonic".into(),
                    clock(
                        "iris's own time.monotonic()",
                        "arbitrary (only differences mean anything)",
                        "seconds",
                        &["film.relay_span_seconds", "film.gap_seconds_max", "take.wall_seconds", "chrome_clock.sample[]"],
                        Some("chrome's metadata.timestamp is carried beside the host's in chrome_clock.sample as an annotation and is never paced against"),
                    ),
                ),
                ("wall".into(), clock("the wall clock", "1970-01-01T00:00:00Z", "seconds", &["recorded_at_unix"], None)),
            ]),
        ),
        ("timeline".into(), i.timeline.clone()),
        ("vtt".into(), i.vtt.clone()),
        ("stills".into(), i.stills.clone()),
        ("quality".into(), i.quality.clone()),
        ("variant".into(), i.variant.clone()),
        ("take".into(), head.clone()),
        (
            "film".into(),
            Value::dict(vec![
                ("seconds".into(), i.detail.get("recorder_span_seconds").cloned().unwrap_or(Value::Null)),
                ("relay_span_seconds".into(), Value::Float(report.span_seconds)),
                ("frames_relayed".into(), Value::Int(report.frames)),
                ("frames_forwarded".into(), i.arrived.map_or(Value::Null, Value::Int)),
                ("frames_pushed".into(), Value::Int(report.pushed)),
                (
                    "frames_relayed_note".into(),
                    s("forwarding is send_no_wait and has no receipt; `file.compositor_decoded` counts frames that landed and became the held frame, `compositor_stale` counts frames the sequence guard dropped because a newer one had already landed, and `compositor_errors` counts failed decodes, so frames_relayed minus (decoded + stale + errors) is 0 or the few frames still in flight at stop"),
                ),
                ("frames_dropped".into(), Value::Int(report.dropped_frames)),
                ("relay_fps_mean_measured".into(), fl(report.fps_mean)),
                ("fps_nominal_claimed".into(), Value::Null),
                ("why_no_nominal_fps".into(), s("every take measured is variable-rate: the compositor drives MediaRecorder from its own rAF loop and rAF is not a metronome")),
                ("gap_seconds_p50".into(), fl(report.gap_seconds_p50)),
                ("gap_seconds_max".into(), fl(report.gap_seconds_max)),
                ("dark_stretches_seconds".into(), Value::List(report.dark_stretches.iter().map(|g| Value::Float(*g)).collect())),
                ("shielded_frames".into(), Value::Int(report.shielded_frames)),
                ("why_shielded".into(), s("frames relayed while a credential was being typed are ACKED and DROPPED, never forwarded, so the sign-in cannot reach the file even if the app renders the password in plain text")),
                ("why_dark_stretches".into(), s("a stretch with no frame is what a viewer sees as a freeze; a WebGL route's mount is about 0.3s and up to 1.3s on a loaded box, landing after the navigation commit rather than at it")),
            ]),
        ),
        ("file".into(), i.detail.clone()),
        ("container".into(), i.container.map_or(Value::Null, Film::to_value)),
        ("direction".into(), i.direction.clone()),
        ("steps".into(), Value::List(steps)),
        ("environment".into(), i.doc.get("header").cloned().unwrap_or(Value::Null)),
        ("blackhole".into(), Value::Bool(!allow_all)),
        ("allow_hosts".into(), head.get("allow_hosts").cloned().unwrap_or_else(|| Value::List(vec![]))),
        ("resolver_rule".into(), head.get("resolver_rule").cloned().unwrap_or(Value::Null)),
        ("isolation".into(), head.get("isolation").cloned().unwrap_or_else(|| s(if allow_all { "off" } else { "default" }))),
        ("allow_host_sources".into(), sources),
        ("allow_hosts_policy".into(), Value::Str(allow_hosts_policy(head))),
        (
            "why_blackhole".into(),
            Value::Str(if allow_all {
                "iris did NOT blackhole third-party hosts, which is the default for a recording: a reel of a stranger's site with their logo removed is a false picture of them".to_string()
            } else {
                format!(
                    "iris blackholed third-party hosts{}, so any missing logo, font or hero image in this film was removed by iris and is NOT a fact about the site",
                    if allow_hosts.is_empty() { String::new() } else { format!(" EXCEPT the allowed ones ({})", allow_hosts.join(", ")) }
                )
            }),
        ),
        (
            "pointer".into(),
            Value::dict(vec![
                ("moves_pushed".into(), Value::Int(i.relay.pointer_moves())),
                ("moves_drawn".into(), i.detail.get("compositor_cursor_positions").cloned().unwrap_or(Value::Null)),
                ("positions_drawn".into(), i.detail.get("compositor_cursor_positions").cloned().unwrap_or(Value::Null)),
                ("glide_pushes".into(), Value::Int(i.relay.cursor_pushes())),
                (
                    "note".into(),
                    s("the cursor is drawn from the position the relay reads at each frame AND from every glide or drag event pushed independent of frames; the film's own arrival gaps are under `film.gap_seconds_*`"),
                ),
            ]),
        ),
        (
            "chrome_clock".into(),
            Value::dict(vec![
                ("pairs_recorded".into(), Value::Int(pair_count as i64)),
                (
                    "note".into(),
                    s("host monotonic against chrome's metadata.timestamp on the same frames; chrome's jumps ~2.93s once in about 1 run in 8, at an unpredictable point, which is why nothing is paced against it"),
                ),
                ("sample".into(), Value::List(pairs.iter().map(|(a, b)| Value::List(vec![Value::Float(*a), Value::Float(*b)])).collect())),
            ]),
        ),
    ]);
    store_sidecar(door, i.out, &payload, i.outside_root, i.lost).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn detail(pairs: Vec<(&str, Value)>) -> Value {
        Value::dict(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
    }

    #[test]
    fn the_sidecars_allow_host_sources_is_an_object_in_list_order_as_the_pythons_dict_is() {
        let l = |xs: &[&str]| Value::List(xs.iter().map(|x| Value::Str((*x).to_string())).collect());
        let head = detail(vec![
            ("allow_hosts", l(&["cdn.example.invalid", "fonts.example.invalid", "own.example.invalid", "cdn.example.invalid"])),
            ("file_hosts", l(&["cdn.example.invalid"])),
            ("call_hosts", l(&["fonts.example.invalid", "cdn.example.invalid"])),
        ]);
        let got = allow_host_sources(&head);
        let want = Value::Dict(vec![
            ("cdn.example.invalid".to_string(), Value::Str("file".into())),
            ("fonts.example.invalid".to_string(), Value::Str("call".into())),
            ("own.example.invalid".to_string(), Value::Str("shipped".into())),
        ]);
        assert_eq!(got, want);
        assert!(matches!(allow_host_sources(&detail(vec![])), Value::Dict(ref d) if d.is_empty()));
    }

    #[test]
    fn a_recorder_that_did_not_stop_is_unverified_encoder_with_the_pythons_words() {
        let d = detail(vec![("error", Value::Str("the recorder did not stop".into()))]);
        let (state, why) = film_fault(Some("x.mp4"), 0, &d, None).unwrap();
        assert_eq!(state, "unverified:encoder");
        assert_eq!(why, "the take ran and the recorder did not stop cleanly (the recorder did not stop), so no film was produced. No file was written.");
    }

    #[test]
    fn a_browser_that_stopped_answering_loses_the_film_and_keeps_the_ledger() {
        let d = detail(vec![("browser_error", Value::Str("the recorder could not be stopped (the scratch document threw: Uncaught)".into()))]);
        let (state, why) = film_fault(Some("x.mp4"), 0, &d, None).unwrap();
        assert_eq!(state, "unverified:record");
        assert_eq!(why, "the take ran but the film was lost: the recorder could not be stopped (the scratch document threw: Uncaught). No film was kept. The step ledger is whole and rides on this result.");
    }

    #[test]
    fn no_out_is_no_fault_and_a_truncated_prefix_with_nothing_kept_says_nothing_was_written() {
        let d = detail(vec![("chunk_count", Value::Int(1)), ("chunks_written", Value::Int(0)), ("empty_chunks", Value::Int(0)), ("failed_pulls", Value::Int(0)), ("kept", Value::Null)]);
        assert!(film_fault(None, 100, &d, None).is_none());
        let (state, why) = film_fault(Some("x.mp4"), 0, &d, None).unwrap();
        assert_eq!(state, "unverified:encoder");
        assert_eq!(why, "the film is truncated at chunk 0 of 1: the write-out's bound ran out before the rest could be read out of the browser. Nothing was written, and any file already at that path is untouched.");
    }

    #[test]
    fn a_film_that_does_not_hold_together_names_the_boxes_reason() {
        let d = detail(vec![("chunk_count", Value::Int(1)), ("chunks_written", Value::Int(1)), ("empty_chunks", Value::Int(0)), ("failed_pulls", Value::Int(0)), ("kept", Value::Str("x.mp4".into()))]);
        let c = mp4::read_bytes(b"not an mp4", "x.mp4");
        let (state, why) = film_fault(Some("x.mp4"), 10, &d, Some(&c)).unwrap();
        assert_eq!(state, "unverified:container");
        assert_eq!(
            why,
            "the take wrote 10 byte(s) and the file does not hold together: truncated: box 'an m' runs to 1852797984, past the end at 10. Bytes on disk are not a film, and iris will not call one recorded on a byte count."
        );
    }

    #[test]
    fn the_avc_profile_is_the_containers_and_never_the_request() {
        assert_eq!(avc1_profile("video/mp4;codecs=avc1.42001f"), Some(0x42));
        assert_eq!(avc1_profile("video/mp4"), None);
    }

    #[test]
    fn the_caption_file_name_is_the_films_stem_and_never_the_films_own_name() {
        assert_eq!(vtt_path("/a/take.mp4").as_deref(), Some("/a/take.vtt"));
        assert_eq!(vtt_path("/a/take.webm").as_deref(), Some("/a/take.vtt"));
        assert_eq!(vtt_path("/a/take.vtt"), None);
        assert_eq!(vtt_path("/a.b/take").as_deref(), Some("/a.b/take.vtt"));
    }

    /// An earlier take's film at `<dir>/take.mp4` with `n` stills of `size` bytes each, listed by `<dir>/take.mp4.json`, as `recorder._store_stills` left them.
    fn earlier_take_with_stills(tag: &str, n: usize, size: usize) -> (std::path::PathBuf, Vec<String>) {
        let dir = std::env::temp_dir().join(format!("iris-wt-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("take.mp4.stills")).unwrap();
        let mut rows = Vec::new();
        let mut names = Vec::new();
        for i in 0..n {
            let rel = format!("take.mp4.stills/{:02}-s{i}.png", i + 1);
            let bytes = vec![u8::try_from(i % 251).unwrap(); size];
            std::fs::write(dir.join(&rel), &bytes).unwrap();
            let sha = hex(digest::digest(&digest::SHA256, &bytes).as_ref());
            rows.push(format!("{{\"still\": {{\"path\": \"{rel}\", \"sha256\": \"{sha}\"}}}}"));
            names.push(rel);
        }
        std::fs::write(dir.join("take.mp4"), b"film").unwrap();
        std::fs::write(dir.join("take.mp4.json"), format!("{{\"timeline\": {{\"steps\": [{}]}}}}", rows.join(", "))).unwrap();
        (dir, names)
    }

    /// `_store_stills` for a take that asked for NO still: `null` where nothing was asked and nothing stale was removed, else the block.
    fn store_none(kept: Option<&str>, refuse: Option<&str>) -> Value {
        let env: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        let door = Door::new(&env);
        let mut timeline = Value::dict(vec![("steps".into(), Value::List(vec![]))]);
        store_stills(&door, kept, &mut timeline, &mut std::collections::HashMap::new(), false, refuse).1
    }

    fn removed_names(block: &Value) -> Vec<String> {
        match block.get("removed_stale") {
            Some(Value::List(v)) => v.iter().filter_map(|x| x.as_str().map(str::to_string)).collect(),
            other => panic!("no removed_stale list: {other:?}"),
        }
    }

    #[test]
    fn a_native_take_removes_every_still_an_earlier_take_left_up_to_the_pythons_bound_of_64() {
        // `stills.COUNT_MAX` = `timeline_schema.STILLS_MAX` = 64: an earlier take that kept 30 left 30, and all 30 go, named in the sidecar's order.
        let (dir, names) = earlier_take_with_stills("thirty", 30, 16);
        let block = store_none(Some(dir.join("take.mp4").to_str().unwrap()), None);
        assert_eq!(removed_names(&block), names);
        assert_eq!(names.len(), 30);
        assert!(!dir.join("take.mp4.stills").exists(), "the emptied directory goes with them");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_stale_still_remover_stops_listing_at_64_as_the_python_does() {
        let (dir, names) = earlier_take_with_stills("seventy", 70, 16);
        let block = store_none(Some(dir.join("take.mp4").to_str().unwrap()), None);
        assert_eq!(removed_names(&block), names[..64].to_vec());
        assert!(dir.join(&names[64]).exists(), "a row past the bound is never listed, so its file stays");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_still_up_to_24_mib_is_removed_and_one_byte_over_is_left() {
        // `stills.PNG_BYTES_MAX` = `timeline_schema.STILL_BYTES_MAX` = 24 << 20 (the old 16 MiB left a still of 20 MiB beside a film it does not describe).
        let (dir, names) = earlier_take_with_stills("big", 1, 20 << 20);
        let block = store_none(Some(dir.join("take.mp4").to_str().unwrap()), None);
        assert_eq!(removed_names(&block), names);
        let _ = std::fs::remove_dir_all(&dir);
        let (dir, names) = earlier_take_with_stills("huge", 1, (24 << 20) + 1);
        assert!(matches!(store_none(Some(dir.join("take.mp4").to_str().unwrap()), None), Value::Null), "nothing removed is no block");
        assert!(dir.join(&names[0]).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_duplicated_path_keeps_the_last_hash_as_the_pythons_dict_does() {
        let dir = std::env::temp_dir().join(format!("iris-wt-dup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("take.mp4.stills")).unwrap();
        let rel = "take.mp4.stills/01-a.png";
        std::fs::write(dir.join(rel), b"png-bytes").unwrap();
        let good = hex(digest::digest(&digest::SHA256, b"png-bytes").as_ref());
        let bad = "0".repeat(64);
        let row = |sha: &str| format!("{{\"still\": {{\"path\": \"{rel}\", \"sha256\": \"{sha}\"}}}}");
        std::fs::write(dir.join("take.mp4.json"), format!("{{\"timeline\": {{\"steps\": [{}, {}]}}}}", row(&bad), row(&good))).unwrap();
        let listed = earlier_stills(dir.join("take.mp4").to_str().unwrap());
        assert_eq!(listed, vec![(rel.to_string(), good)]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_hash_is_64_characters_as_the_pythons_len_counts_them_never_64_bytes() {
        // review round 2 L1: `len(sha) == 64` counts characters; 32 two-byte characters are 64 bytes and 32 characters, so the oracle skips the row
        // and the good hash before it stays, where a byte count let the junk row take the slot (and the still that matches the good hash was kept).
        let dir = std::env::temp_dir().join(format!("iris-wt-sha-chars-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("take.mp4.stills")).unwrap();
        let rel = "take.mp4.stills/01-a.png";
        std::fs::write(dir.join(rel), b"png-bytes").unwrap();
        let good = hex(digest::digest(&digest::SHA256, b"png-bytes").as_ref());
        let junk = "\u{e9}".repeat(32);
        assert_eq!((junk.len(), junk.chars().count()), (64, 32));
        let row = |sha: &str| format!("{{\"still\": {{\"path\": \"{rel}\", \"sha256\": \"{sha}\"}}}}");
        std::fs::write(dir.join("take.mp4.json"), format!("{{\"timeline\": {{\"steps\": [{}, {}]}}}}", row(&good), row(&junk))).unwrap();
        let listed = earlier_stills(dir.join("take.mp4").to_str().unwrap());
        assert_eq!(listed, vec![(rel.to_string(), good)]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_still_path_has_the_shape_the_schema_gives_it() {
        assert!(still_path_shaped("take.mp4.stills/01-step-1.png"));
        assert!(!still_path_shaped("take.mp4.stills/1-x.png"));
        assert!(!still_path_shaped("../take.mp4.stills/01-x.png"));
        assert!(!still_path_shaped("take.mp4/01-x.png"));
        // `[^/\\\x00]{1,255}\.stills/`: the 255 counts the name BEFORE `.stills` (255 passes the oracle's regex, 256 does not).
        assert!(still_path_shaped(&format!("{}.stills/01-x.png", "a".repeat(255))));
        assert!(!still_path_shaped(&format!("{}.stills/01-x.png", "a".repeat(256))));
    }
}
