//! OPT-IN DOWNLOADS (`iris/downloads.py`; P8-37): saved into a directory iris owns, named by iris, capped, and never executed.
//!
//! THE DEFAULT IS STILL DENY (P7-12): every launch sends `Browser.setDownloadBehavior deny`, and nothing here does anything until a SESSION opted in (`Browser::allow_downloads`, which
//! switches Chrome to `allowAndName`: Chrome writes each file NAMED BY ITS GUID into `<session artifact directory>/downloads/`). Everything after that is iris's: the directory, the cap
//! and the count ([`iris_cdp::downloads::Tracker`], the reader's, and the file door in [`crate::downloads_fs`]), the NAME ([`sanitize_name`]) and the report (`finish`, `record`).
//!
//! The security rules of this module, each with its Python line (`iris/downloads.py`) and the Rust test that holds it (`tests/downloads_real.rs` unless named):
//!
//! * **nothing is saved without the opt-in**: the tracker is off and `finish` returns the step as it was (`tracker(b)`, 329);
//! * **no name escapes the directory**: the page's `suggestedFilename` is reduced to the last component, every character that is not a letter, digit, mark or one of
//!   `._-+()[]@,=~#&'` and a space becomes `_`, leading and trailing dots and spaces go, a leading `-` becomes `_`, at most 120 bytes (`sanitize_name`, 124; `tests/downloads_differential.rs`);
//! * **a runnable name is not runnable by its name**: an executable-looking extension anywhere in the name gets `.download` appended, and the file is mode 0600 (`EXECUTABLE_EXTENSIONS`, 85);
//! * **a name shaped like Chrome's temp file is never iris's**: it is prefixed `file-`, and a numbered candidate that would have that shape is skipped (`candidates`, 170);
//! * **a credential a page puts in a file name does not become the file's name**: `safe_name` (414) renames to `download-<n><ext>` and keeps only `[A-Za-z0-9]{1,8}` as the extension;
//! * **the caps**: 25 MiB a file by default, 16 files, 256 MiB in all, and a refused one leaves nothing on disk (`Tracker`, 186; `iris_cdp::downloads` tests and `downloads_real.rs`);
//! * **the move** is the descriptor-based door of [`crate::downloads_fs`] (a symlinked directory, a planted link, a hard link, a special file, a name already taken).

use std::time::{Duration, Instant};

use iris_cdp::downloads::{Rec, LIST_LIMIT, MIB};
use iris_cdp::Browser;
use iris_state::outpath::Door;
use iris_verdict::{pystr, text, withhold, Value};

use crate::downloads_fs::{self, is_chrome_temp_name};
use crate::pydict;
use crate::unicode_lnm::LNM;

/// A saved name is at most this many BYTES (the filesystem's limit is 255; leave room for a number).
pub const NAME_MAX: usize = 120;
/// How long a step waits for the downloads it started, and how often it looks at the growing file.
pub const WAIT: Duration = Duration::from_secs(5);
pub const POLL: Duration = Duration::from_millis(20);
/// Names tried for one download before `adopt_download` gives up ("name", "name-2", ... "name-N").
pub const CANDIDATES: usize = 1000;
pub const SUFFIX: &str = ".download";
const EXT_MAX: usize = 16;
const SAFE_ASCII: &str = "._-+()[]@,=~#&' ";
/// The idle tick's cadence while a download may still be running (`service` returned true), in seconds.
pub const SERVICE_FAST: f64 = 0.5;
const KEPT_EXT_MAX: usize = 8;
const LEAK_RUN: usize = 4;
const RENAMED_EXT: &str = ".bin";

/// A name with ANY of these as an extension (every dot-separated piece after the first, any case, spaces and dots at the ends of a piece ignored) is not directly runnable by its name
/// once `.download` follows it. On Linux the control that matters is mode 0600 (no execute bit); the suffix is for the filesystems and file managers that decide what a file is by its name.
const EXECUTABLE_EXTENSIONS: &[&str] = &[
    ".exe", ".sh", ".bat", ".cmd", ".com", ".scr", ".msi", ".app", ".jar", ".py", ".pl", ".ps1", ".vbs", ".js", ".desktop", ".command", ".run", ".bin", ".hta", ".lnk", ".url", ".cpl", ".msc",
    ".vbe", ".wsf", ".wsh", ".reg", ".so", ".dll", ".dylib", ".pyc", ".appimage", ".bash", ".zsh", ".ksh", ".fish", ".csh", ".awk", ".rb", ".php", ".pif", ".gadget", ".inf", ".scf", ".jse",
    ".ps1xml", ".psm1", ".application", ".appref-ms", ".workflow", ".action", ".pkg", ".deb", ".rpm", ".dmg", ".iso", ".img", ".vhd", ".apk", ".ipa", ".xpi", ".crx", ".docm", ".xlsm", ".pptm",
    ".chm", ".lib", ".elf", ".out", ".ko", ".mjs", ".cjs", ".pyw", ".pyz", ".jnlp", ".sct", ".settingcontent-ms",
];

fn executable(ext: &str) -> bool {
    EXECUTABLE_EXTENSIONS.contains(&ext)
}

/// `_runs_by_name(name)`: does ANY extension of `name` (every piece after the first dot) name a type that runs by its name?
fn runs_by_name(name: &str) -> bool {
    name.split('.').skip(1).any(|piece| executable(&format!(".{}", pystr::lower(piece.trim_matches([' ', '.'])))))
}

/// `_fit(stem, tail)`: `stem` cut so `stem + tail` is at most [`NAME_MAX`] bytes, on a character boundary.
fn fit(stem: &str, tail: &str) -> String {
    let room = NAME_MAX.saturating_sub(tail.len());
    let mut cut = stem.to_string();
    while cut.len() > room {
        cut.pop();
    }
    cut
}

fn in_lnm(cp: u32) -> bool {
    LNM.binary_search_by(|&(lo, hi)| if cp < lo { std::cmp::Ordering::Greater } else if cp > hi { std::cmp::Ordering::Less } else { std::cmp::Ordering::Equal }).is_ok()
}

/// `sanitize_name(raw)`: `raw`, a download's suggested file name, as a name iris will save it under. Always a usable name.
///
/// The page chose the string, so: the last component after `/` or `\` (both, whatever the platform); every character that is not a letter, digit, mark or one of `._-+()[]@,=~#&'` and a
/// space becomes `_` (controls, NUL, bidi marks, shell metacharacters, symbols); leading and trailing dots and spaces go (no hidden file, no trailing-dot trick); a leading `-` becomes
/// `_` (it cannot read as a flag); at most [`NAME_MAX`] bytes with the extension kept; an executable-looking extension anywhere in the name (any case, EVERY piece after the first dot:
/// `x.exe.txt` too) gets `.download` appended, so the file is not runnable by its name; and a name shaped exactly like Chrome's own temp file (a UUID) is prefixed `file-` so nothing iris
/// names is ever mistaken for a partial. Nothing, `.`, `..` or an empty result is `download`. Idempotent.
#[must_use]
pub fn sanitize_name(raw: Option<&str>) -> String {
    let text = raw.unwrap_or("");
    let last = text.rsplit(['\\', '/']).next().unwrap_or("");
    let mapped: String = last
        .chars()
        .map(|c| {
            if c.is_ascii() {
                if c.is_ascii_alphanumeric() || SAFE_ASCII.contains(c) { c } else { '_' }
            } else if in_lnm(c as u32) {
                c
            } else {
                '_'
            }
        })
        .collect();
    let mut name = mapped.trim_matches([' ', '.']).to_string();
    if let Some(rest) = name.strip_prefix('-') {
        name = format!("_{rest}");
    }
    if name.is_empty() {
        return "download".to_string();
    }
    let (mut stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 && name.len() - i - 1 + 1 <= EXT_MAX => (name[..i].to_string(), name[i..].to_string()),
        _ => (name.clone(), String::new()),
    };
    // `not dot or not stem or len(ext.encode()) + 1 > _EXT_MAX`: the dot was found, the stem is not empty, and `len(ext) + 1 <= 16` (the ext WITHOUT its dot, plus one)
    let tail = format!("{ext}{}", if runs_by_name(&name) && pystr::lower(&ext) != SUFFIX { SUFFIX } else { "" });
    stem = fit(&stem, &tail).trim_matches([' ', '.']).to_string();
    if stem.is_empty() {
        let d = format!("download{tail}");
        return if d.len() <= NAME_MAX { d } else { "download".to_string() };
    }
    let mut out = format!("{stem}{tail}");
    if is_chrome_temp_name(&out) || is_chrome_temp_name(&stem) {
        stem = fit(&format!("file-{stem}"), &tail);
        out = format!("{stem}{tail}");
    }
    out
}

/// `candidates(name)`: `name`, then `name-2`, `name-3`, ... (the number goes before the extension, and before `.download`).
#[must_use]
pub fn candidates(name: &str) -> Vec<String> {
    let mut out = vec![name.to_string()];
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (name[..i].to_string(), name[i..].to_string()),
        _ => (name.to_string(), String::new()),
    };
    for n in 2..=CANDIDATES {
        let tail = format!("-{n}{ext}");
        let cand = format!("{}{tail}", fit(&stem, &tail));
        if is_chrome_temp_name(&cand) {
            continue; // a numbered name is a name iris chose: never one shaped like a partial
        }
        out.push(cand);
    }
    out
}

/// The scrub of every credential typed into this browser (`scrubber(b)`): `None` for none.
pub struct Scrub {
    secrets: Vec<String>,
}

impl Scrub {
    /// `scrubber(b)`: built from the values the session remembers; `None` when there are none.
    #[must_use]
    pub fn of(secrets: &[String]) -> Option<Scrub> {
        let held: Vec<String> = secrets.iter().filter(|s| !s.is_empty()).cloned().collect();
        if held.is_empty() { None } else { Some(Scrub { secrets: held }) }
    }

    #[must_use]
    pub fn apply(&self, t: &str) -> String {
        let refs: Vec<&str> = self.secrets.iter().map(String::as_str).collect();
        withhold::scrub(t, &refs, false, withhold::SHORT_PASSWORD)
    }
}

fn clean(scrub: Option<&Scrub>, t: &str) -> String {
    scrub.map_or_else(|| t.to_string(), |s| s.apply(t))
}

fn clean_opt(scrub: Option<&Scrub>, t: Option<&str>) -> Value {
    t.map_or(Value::Null, |t| Value::Str(clean(scrub, t)))
}

/// `_carries_a_credential(ext, secrets)`: does `ext` hold a typed credential, or ANY run of four or more characters of one (case folded)? The scrub matches a whole value, so a
/// credential with a dot in it split at the last dot leaves its tail as an "extension" the scrub no longer recognises.
fn carries_a_credential(ext: &str, secrets: &[String]) -> bool {
    let low = pystr::lower(ext);
    for secret in secrets.iter().filter(|s| !s.is_empty()) {
        let flat: Vec<char> = pystr::lower(secret).chars().take(512).collect();
        let whole: String = flat.iter().collect();
        if low.contains(&whole) {
            return true;
        }
        let runs = flat.len().saturating_sub(LEAK_RUN - 1);
        if (0..runs).any(|i| low.contains(&flat[i..(i + LEAK_RUN).min(flat.len())].iter().collect::<String>())) {
            return true;
        }
    }
    false
}

/// `_safe_name(scrub, rec, name)`: `(name, renamed)`: `name` itself, or `download-<n><ext>` when it carries a typed credential in any form. The file lives on disk under this name and
/// outlives the session, so a credential a page put in its suggested file name must not become part of the artifact's name. The extension the page chose is kept ONLY when it is
/// `[A-Za-z0-9]{1,8}`, the scrub leaves it alone and it holds no run of four or more characters of a typed credential; any other extension becomes `.bin` (which `sanitize_name` then
/// suffixes `.download`, like any runnable name).
fn safe_name(scrub: Option<&Scrub>, seq: i64, name: &str) -> (String, bool) {
    let Some(s) = scrub else { return (name.to_string(), false) };
    if s.apply(name) == name {
        return (name.to_string(), false);
    }
    let keep = match name.rfind('.') {
        None => String::new(),
        Some(i) => {
            let ext = &name[i + 1..];
            let plain = !ext.is_empty() && ext.len() <= KEPT_EXT_MAX && ext.bytes().all(|b| b.is_ascii_alphanumeric());
            if plain && s.apply(ext) == ext && !carries_a_credential(ext, &s.secrets) { format!(".{ext}") } else { RENAMED_EXT.to_string() }
        }
    };
    (sanitize_name(Some(&format!("download-{seq}{keep}"))), true)
}

fn stat_size(dir: Option<String>) -> impl FnMut(&str) -> Option<i64> {
    move |name| {
        let d = dir.as_deref()?;
        std::fs::metadata(iris_os::path::separated(d, name)).ok().map(|m| i64::try_from(m.len()).unwrap_or(i64::MAX))
    }
}

/// `t.poll_disk(cancel, stat_size)` on the browser's tracker, and the cancels it asked for sent after the lock is let go.
fn poll(b: &Browser) {
    let mut cancels: Vec<String> = Vec::new();
    b.downloads(|t| {
        let mut size = stat_size(t.dir.clone());
        t.poll_disk(&mut |g| cancels.push(g.to_string()), &mut size);
    });
    for g in cancels {
        b.cancel_download_nowait(&g);
    }
}

fn on(b: &Browser) -> bool {
    b.downloads(|t| t.on)
}

/// `_adopt(t, rec, scrub)`: move a completed download from its GUID name to its sanitised one. Records the outcome on the tracker's row.
fn adopt(b: &Browser, door: &Door, rec: &Rec, scrub: Option<&Scrub>) {
    let (name, renamed) = safe_name(scrub, rec.seq, &sanitize_name(rec.raw_name.as_deref()));
    let (artifact_dir, cap) = b.downloads(|t| (t.artifact_dir.clone().unwrap_or_default(), t.cap));
    let mut names = candidates(&name).into_iter();
    let got = downloads_fs::adopt_download(door, &artifact_dir, &rec.guid, &mut names, cap);
    b.downloads(|t| {
        let Some(r) = t.rec_mut(&rec.guid) else { return };
        match got {
            Err(why) => {
                "failed".clone_into(&mut r.state);
                r.reason = Some(why);
            }
            Ok(a) => {
                r.adopted = true;
                r.renamed = renamed;
                "completed".clone_into(&mut r.state);
                r.rel = downloads_fs::rel_to_root(door, &a.path);
                r.name = Some(a.name);
                r.bytes = Some(a.bytes);
                r.sha256 = Some(a.sha256);
                r.path = Some(a.path);
                t.forget_guid(&rec.guid);
            }
        }
    });
}

/// `_settle(t, rec, scrub)`: bring one record to where it can be reported: adopt a finished file, discard a refused or dead one.
fn settle(b: &Browser, door: &Door, rec: &Rec, scrub: Option<&Scrub>) {
    if rec.adopted {
        return;
    }
    if rec.state == "in-progress" && rec.chrome_done && rec.chrome.as_deref() == Some("completed") {
        adopt(b, door, rec, scrub);
    } else if matches!(rec.state.as_str(), "canceled" | "failed") || rec.refused() {
        if rec.chrome_done && !rec.discarded {
            let artifact_dir = b.downloads(|t| t.artifact_dir.clone().unwrap_or_default());
            let _ = downloads_fs::discard_download(&artifact_dir, &rec.guid);
            b.downloads(|t| {
                if let Some(r) = t.rec_mut(&rec.guid) {
                    r.discarded = true;
                }
                t.forget_guid(&rec.guid);
            });
        }
    }
}

fn settle_all(b: &Browser, door: &Door, secrets: &[String]) {
    let scrub = Scrub::of(secrets);
    let recs: Vec<Rec> = b.downloads(|t| t.entries.clone());
    for r in &recs {
        settle(b, door, r, scrub.as_ref());
    }
}

/// `begin(b)`: the mark a step reads BEFORE it dispatches: downloads with a higher `seq` are this step's. `None` when off.
pub fn begin(b: &Browser, door: &Door, secrets: &[String]) -> Option<i64> {
    if !on(b) {
        return None;
    }
    poll(b);
    settle_all(b, door, secrets);
    Some(b.downloads(|t| t.seq))
}

/// `refresh(b)`: the tracker after a short read of the pipe and a settle of everything finished. `false` when off.
pub fn refresh(b: &Browser, door: &Door, secrets: &[String], held_dialog: bool) -> bool {
    if !on(b) {
        return false;
    }
    if !held_dialog {
        std::thread::sleep(Duration::from_millis(50));
    }
    poll(b);
    settle_all(b, door, secrets);
    true
}

/// `guard(b)`: what every iris call that reaches a session does for a session that saves downloads (the door's half of the caps). Nothing reads Chrome's pipe between calls in the
/// Python, so the download a page timer started was unknown until the pipe was read; here the reader sees it at once, and the caps and the settle still run at this door.
pub fn guard(b: &Browser, door: &Door, secrets: &[String], held_dialog: bool) {
    refresh(b, door, secrets, held_dialog);
}

/// `service(b)`: the idle-tick look at one opted-in session. `true` while a download may still run.
pub fn service(b: &Browser, door: &Door, secrets: &[String], held_dialog: bool) -> bool {
    if !refresh(b, door, secrets, held_dialog) {
        return false;
    }
    b.downloads(|t| t.entries.iter().any(|r| r.state == "in-progress" && !r.chrome_done))
}

/// `record(rec, scrub)`: one download as a result carries it. Every `page` field is escaped, and run through the scrub where it is built; none is a path out of the directory.
#[must_use]
pub fn record(rec: &Rec, scrub: Option<&Scrub>) -> Value {
    let esc = |s: &Option<String>, limit: Option<usize>| -> Option<String> {
        let t = text::printable(s.as_deref().unwrap_or(""), limit).into_string();
        if t.is_empty() { None } else { Some(t) }
    };
    let bytes = if rec.adopted { rec.bytes } else { Some(rec.received) };
    pydict! {
        "name" => clean_opt(scrub, esc(&rec.name, Some(text::FILE_LIMIT)).as_deref()),
        "bytes" => bytes.map_or(Value::Null, Value::Int),
        "path" => clean_opt(scrub, esc(&rec.path, None).as_deref()),
        "rel" => clean_opt(scrub, esc(&rec.rel, None).as_deref()),
        "sha256" => rec.sha256.clone().map_or(Value::Null, Value::Str),
        "state" => Value::Str(rec.state.clone()),
        "suggested" => clean_opt(scrub, rec.suggested.as_deref()),
        "url" => clean_opt(scrub, rec.url.as_deref()),
        "renamed" => Value::Bool(rec.renamed),
        "reason" => clean_opt(scrub, esc(&rec.reason, Some(300)).as_deref())
    }
}

/// `outcome_note(rows)`: the sentence tail a reason carries for what became of the downloads: saved, refused, still running.
#[must_use]
pub fn outcome_note(rows: &[Rec]) -> String {
    let first = &rows[0];
    let more = if rows.len() > 1 { format!(" (and {} more)", rows.len() - 1) } else { String::new() };
    if first.adopted {
        let renamed = if first.renamed { " (renamed: the page's file name carried a value iris typed into a credential field)" } else { "" };
        let sha: String = first.sha256.as_deref().unwrap_or("").chars().take(12).collect();
        return format!(
            "; iris saved the download as {}{renamed} ({} bytes, sha256 {sha}...) in the session's downloads directory, mode 0600, never opened or run{more}",
            text::printable(first.name.as_deref().unwrap_or(""), Some(text::FILE_LIMIT)).as_str(),
            first.bytes.unwrap_or(0)
        );
    }
    if first.state == "in-progress" {
        return format!("; the download was still running when the step returned ({} bytes so far), so nothing is in place yet: `iris downloads` lists it once it finishes{more}", first.received);
    }
    let why = text::printable(first.reason.as_deref().unwrap_or(""), Some(200)).into_string();
    format!("; the download was not saved ({}: {}){more}", first.state, if why.is_empty() { "no reason given" } else { &why })
}

/// `_with_download(res, rows, scrub)`: `res` with its `download` key rebuilt from the tracker (the authority once downloads are saved).
fn with_download(res: &Value, rows: &[Rec], scrub: Option<&Scrub>) -> Value {
    let first = &rows[0];
    let mut dl = match res.get("download") {
        Some(d @ Value::Dict(items)) if !items.is_empty() => d.clone(),
        _ => Value::Dict(vec![]),
    };
    let shown: Option<String> = if first.adopted {
        first.name.clone()
    } else {
        first.raw_name.as_deref().map(|raw| safe_name(scrub, first.seq, &sanitize_name(Some(raw))).0)
    };
    dl.insert("started", Value::Bool(true));
    dl.insert("url", clean_opt(scrub, first.url.as_deref()));
    dl.insert("suggestedFilename", clean_opt(scrub, first.suggested.as_deref()));
    dl.insert("name", shown.map_or(Value::Null, |s| Value::Str(clean(scrub, text::printable(&s, None).as_str()))));
    dl.insert("written", Value::Bool(first.adopted));
    dl.insert("state", Value::Str(first.state.clone()));
    dl.insert("count", Value::Int(i64::try_from(rows.len()).unwrap_or(i64::MAX)));
    dl.insert("downloaded", record(first, scrub));
    dl.insert("downloads", Value::List(rows.iter().take(LIST_LIMIT).map(|r| record(r, scrub)).collect()));
    let mut out = res.clone();
    out.insert("download", dl);
    if let Some(Value::Str(reason)) = out.get("reason").cloned() {
        out.insert("reason", Value::Str(format!("{reason}{}", clean(scrub, &outcome_note(rows)))));
    }
    out
}

/// `finish(b, mark, res)`: `res` (an act's step) with the downloads it started waited for, adopted and reported.
///
/// Waits (bounded by [`WAIT`]) for the downloads this step started to reach a final state, stat-ing the growing file for the cap as it goes, then settles each (adopt / discard) and rewrites
/// the step's `download` key to carry `written`, `state`, `downloaded` and `downloads`. A dialog held means nothing can be asked of the page, but the pipe is still read. A step that
/// started no download is returned as it was, after the caps were applied to any download that is still running from before it.
pub fn finish(b: &Browser, door: &Door, secrets: &[String], mark: Option<i64>, res: Value) -> Value {
    let Some(mark) = mark else { return res };
    if !matches!(res, Value::Dict(_)) || !on(b) {
        return res;
    }
    poll(b);
    // The Python builds `rows` ONCE (`downloads.finish`), after the first read, and every later look reads those same rows: a second download a page starts during this step's wait is
    // not this step's (a later call settles it, `iris downloads` lists it). So the GUIDs are taken once here, and each look re-reads their current state by GUID.
    let mut held: Vec<Rec> = b.downloads(|t| t.entries.iter().filter(|r| r.seq > mark).cloned().collect());
    if held.is_empty() {
        return res;
    }
    let reread = |held: &mut Vec<Rec>| {
        b.downloads(|t| {
            for r in held.iter_mut() {
                // A row the table's cap evicted keeps its last reading, as the Python's list keeps the dict it holds.
                if let Some(now) = t.rec(&r.guid) {
                    *r = now.clone();
                }
            }
        });
    };
    let end = Instant::now() + WAIT;
    loop {
        poll(b);
        reread(&mut held);
        if held.iter().all(|r| r.chrome_done || r.state != "in-progress") || Instant::now() >= end {
            break;
        }
        std::thread::sleep(POLL);
    }
    // One more short read, so a cancel's echo (and the file Chrome deletes for it) is seen.
    if held.iter().any(|r| r.state.starts_with("refused") && !r.chrome_done) {
        std::thread::sleep(Duration::from_millis(100));
    }
    let scrub = Scrub::of(secrets);
    for r in &held {
        settle(b, door, r, scrub.as_ref());
    }
    reread(&mut held);
    with_download(&res, &held, scrub.as_ref())
}

/// The cap a session gets from a caller's `max_download_mb` (`session.open_session`): the default, clamped to the floor and the ceiling.
#[must_use]
pub fn cap_bytes(max_mb: Option<i64>) -> i64 {
    max_mb.unwrap_or(iris_cdp::downloads::DEFAULT_MAX_MB).clamp(iris_cdp::downloads::MIN_MB, iris_cdp::downloads::MAX_MB) * MIB
}
