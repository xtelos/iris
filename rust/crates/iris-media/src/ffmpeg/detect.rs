//! Finding `ffmpeg` and deciding what it can do (`locate`, `parse_listing`, `_decide`, `_probe`, `detect`, `public` of the frozen `iris/ffmpeg.py`).
//!
//! DETECTION IS BY CAPABILITY. The ms-playwright `ffmpeg` answers `-version` and cannot read an mp4 (research M8), so "is something called ffmpeg installed" is the wrong question. [`detect`] runs `-version`,
//! `-demuxers`, `-muxers`, `-decoders`, `-encoders` and `-filters` and decides each use from what those lists say. A box with no ffmpeg, or one that cannot do the use, makes the verb REFUSE BY NAME
//! (`refused:ffmpeg-absent`, `refused:ffmpeg-incapable` with the capability) and never writes a lesser file: no output may differ by box silently, which would be a fallback by another name.
//!
//! WHERE IT IS. [`locate_in`] reads `IRIS_FFMPEG` and `PATH` as OS strings, never as `str`: a value that is not UTF-8 would otherwise read as unset and the PATH search would run in its place, silently
//! ignoring the operator's choice. An override must be an ABSOLUTE path to an executable regular file; a PATH entry that is empty or not absolute is never searched (a `.` there would run whatever
//! `ffmpeg` sits in a directory nobody chose); an entry that is a world-writable directory, or that holds a world-writable `ffmpeg`, is skipped and NAMED in the reason when nothing else is found
//! (`IRIS_FFMPEG` names one on purpose; a PATH walk must not stumble onto it). Executability is asked of the kernel (`access(X_OK)`), never read off mode bits. Nothing is run by `locate`.
//!
//! **D-20a (1), STRICTER THAN THE PYTHON (the owner, 2026-12-12, after the P8-48 security audit and its two review rounds): the whole chain is judged, every hop of it.** The frozen Python looks at the
//! PATH entry and the file only, so a `0755` entry whose `ffmpeg` is a link into a `0777` directory, and a `0755` entry whose PARENT is `0777`, each ran planted code (measured). Here the search
//! does not ask the kernel to resolve the candidate: it WALKS it ([`walk_links`]), component by component and link by link, from the PATH entry as spelled to the final regular file, and every
//! directory the walk passes through (a component of the entry, of a link's target, a directory a `..` leaves, and the directory a link is read in; a relative target is joined to the directory
//! it is read in) is judged, with all its ancestors up to `/`, for the world-write bit, the sticky bit NOT excusing it (so `/tmp` fails). A link in an open directory that leads to a program
//! elsewhere is therefore caught at the link, where a check of the entry and of the file's own directory misses it (measured against the previous version of this search). At most 40 links are
//! followed (the kernel's own `MAXSYMLINKS`); a loop, a longer chain, or a component that cannot be read ends that entry's walk, and the entry is skipped and named with its reason. A candidate that
//! fails is skipped and named, and the search goes on. What is judged is what is run: the final resolved path is what [`Located::path`] carries and what a later stage executes. `IRIS_FFMPEG` is
//! the operator's explicit choice and is not judged this way. What is NOT judged (nothing in D-20a asks it): a group-writable directory, or one another non-root user owns. What stays open is the
//! window between this judgement and the exec (the binary is run by path; a swap by someone who can already write a directory the walk passed through is what the chain check keeps out).
//!
//! STRICTER THAN THE PYTHON in one place: a name that is not UTF-8 (the override, a symlink target the override resolves to, or the PATH entry the search would choose) is refused by name, where the
//! Python (whose `os.environ` decodes with `surrogateescape`) would use it. Every later stage carries a path as text, so a lossy or guessed spelling must never be what runs; the sentence names
//! `IRIS_FFMPEG` or the entry and says it was not used.
//!
//! STATED, NOT SOLVED (the Python's, unchanged): ffmpeg is not sandboxed, so a hostile binary at `IRIS_FFMPEG` runs as the user; the binary is identified at detect time and run by path later, so a swap in
//! that window is not caught; the dynamic loader's environment is not forwarded, so a build that needs `LD_LIBRARY_PATH` reads as unable to run.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use iris_os::files;
use iris_proc::profile::ProfileDir;
use iris_state::dirs::{self, Env};
use iris_state::testclock;
use iris_verdict::{pystr, Value};

use super::argv::Demuxer;
use super::child::{reason_of, run, splitlines, strip, RunState};
use super::{Bounds, Use, ENV};
use crate::cut::util::{pct_g, printable, split_ws};
use crate::pyos;

/// What `os.stat` said about the binary: the identity a cached detection follows (the file, not its name).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime_ns: i64,
}

/// `locate`'s answer: `path` is `None` when there is none, and `reason` then says why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Located {
    /// The REAL path (symlinks resolved), absolute, UTF-8.
    pub path: Option<String>,
    /// `env` for the override, `PATH` for a search.
    pub source: &'static str,
    pub identity: Option<Identity>,
    pub reason: Option<String>,
}

impl Located {
    fn none(source: &'static str, reason: String) -> Located {
        Located { path: None, source, identity: None, reason: Some(reason) }
    }
}

/// An OS string as text for a sentence: valid UTF-8 as it is, each byte that is not as `\xNN`. Never lossy to a character that was not there.
fn spell(s: &OsStr) -> String {
    let mut out = String::new();
    for chunk in s.as_encoded_bytes().utf8_chunks() {
        out.push_str(chunk.valid());
        for b in chunk.invalid() {
            out.push_str(&format!("\\x{b:02x}"));
        }
    }
    out
}

fn world_writable(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| files::is_world_writable(&m))
}

/// The first directory among `start` and every directory above it (up to `/`, but not at or above `ceiling`) that anyone can write, sticky or not. Each is read with `stat`, so a link in the
/// chain is judged by the directory it leads to (a directory the walk passes through is already a resolved one, and so are its ancestors).
fn first_open_directory(start: &Path, ceiling: Option<&Path>) -> Option<PathBuf> {
    let mut at = Some(start);
    while let Some(dir) = at {
        // `dir` is the ceiling or a directory above it: neither it nor anything over it is read
        if ceiling.is_some_and(|c| c.starts_with(dir)) {
            return None;
        }
        if world_writable(dir) {
            return Some(dir.to_path_buf());
        }
        at = dir.parent();
    }
    None
}

/// The links the kernel follows in one path resolution before it answers `ELOOP` (`MAXSYMLINKS`).
const MAX_LINKS: usize = 40;

/// One step of a path still to be walked.
enum Step {
    Root,
    Parent,
    Name(std::ffi::OsString),
}

fn steps_of(path: &Path) -> Vec<Step> {
    path.components()
        .filter_map(|c| match c {
            std::path::Component::RootDir => Some(Step::Root),
            std::path::Component::ParentDir => Some(Step::Parent),
            std::path::Component::Normal(n) => Some(Step::Name(n.to_os_string())),
            std::path::Component::CurDir | std::path::Component::Prefix(_) => None,
        })
        .collect()
}

/// Where a walk ended.
struct Walked {
    /// The final path: every link resolved, no `.` or `..` left.
    real: PathBuf,
    /// Every directory the walk passed through, in the order met: the directory each component was looked up in (so the directory a link is read in, and the one a relative target starts from) and each
    /// directory a `..` left.
    through: Vec<PathBuf>,
}

/// Why a walk did not reach a file: `Missing` is the ordinary "nothing there" (no `ffmpeg` in this entry, a dangling link, a component that is not a directory), which a search passes over without
/// a word; `Failed` carries a reason the entry is skipped and NAMED for (a loop, a component that cannot be read).
enum Stop {
    Missing,
    Failed(String),
}

fn stop_of(e: &std::io::Error) -> Stop {
    match e.kind() {
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory => Stop::Missing,
        _ => Stop::Failed(format!("{} when it was read", pyos::class_of_error(e))),
    }
}

/// Walks `spelled` (an absolute path) link by link, the way the kernel resolves it, and records every directory it passes through. A relative link target is joined to the directory the link is
/// read in, an absolute one restarts at `/`, `..` leaves the directory it is read in (and at `/` stays there). At most [`MAX_LINKS`] links are followed.
fn walk_links(spelled: &Path) -> Result<Walked, Stop> {
    let mut pending: std::collections::VecDeque<Step> = steps_of(spelled).into();
    let mut resolved = PathBuf::from("/");
    let mut through: Vec<PathBuf> = Vec::new();
    let mut links = 0usize;
    while let Some(step) = pending.pop_front() {
        match step {
            Step::Root => resolved = PathBuf::from("/"),
            Step::Parent => {
                through.push(resolved.clone());
                if let Some(up) = resolved.parent() {
                    resolved = up.to_path_buf();
                }
            }
            Step::Name(name) => {
                let next = resolved.join(&name);
                let meta = fs::symlink_metadata(&next).map_err(|e| stop_of(&e))?;
                through.push(resolved.clone());
                if !meta.file_type().is_symlink() {
                    resolved = next;
                    continue;
                }
                links += 1;
                if links > MAX_LINKS {
                    return Err(Stop::Failed(format!("more than {MAX_LINKS} links followed, so a loop of links or a chain longer than the kernel follows")));
                }
                let target = fs::read_link(&next).map_err(|e| stop_of(&e))?;
                if target.as_os_str().is_empty() {
                    return Err(Stop::Missing);
                }
                for step in steps_of(&target).into_iter().rev() {
                    pending.push_front(step);
                }
            }
        }
    }
    Ok(Walked { real: resolved, through })
}

/// Why a candidate the search found is not taken: `Own` for the Python's two reasons (the entry is a world-writable directory, or the file is world-writable), `Chain(dir)` for the D-20a
/// reason (a directory that anyone can write lies on the way: in the entry's own path, in a link's, or over the real file).
enum Unsafe {
    Own,
    Chain(PathBuf),
}

fn judge_chain(dir: &Path, real_meta: &fs::Metadata, through: &[PathBuf], ceiling: Option<&Path>) -> Option<Unsafe> {
    if world_writable(dir) || files::is_world_writable(&real_meta) {
        return Some(Unsafe::Own);
    }
    through.iter().find_map(|d| first_open_directory(d, ceiling)).map(Unsafe::Chain)
}

/// `locate()` over the process's own environment: `IRIS_FFMPEG` and `PATH`, as OS strings.
#[must_use]
pub fn locate() -> Located {
    locate_in(std::env::var_os(ENV).as_deref(), std::env::var_os("PATH").as_deref())
}

/// [`locate`] over a given `IRIS_FFMPEG` and `PATH` (`None` is unset), so a test names both without touching the process.
#[must_use]
pub fn locate_in(override_: Option<&OsStr>, path_var: Option<&OsStr>) -> Located {
    locate_core(override_, path_var, None)
}

/// [`locate_in`] with the chain judged only BELOW `ceiling`: the directory `ceiling` itself and everything above it are not read. A test door and nothing else: a checkout under a user's home
/// can sit below a directory that is world-writable on that box (a checkout's parent was `0777` on the machine this was written on), and a test of the safe case has to build its tree under one.
/// Nothing in the product calls it.
#[must_use]
pub fn locate_in_below(override_: Option<&OsStr>, path_var: Option<&OsStr>, ceiling: &Path) -> Located {
    locate_core(override_, path_var, Some(ceiling))
}

fn locate_core(override_: Option<&OsStr>, path_var: Option<&OsStr>, ceiling: Option<&Path>) -> Located {
    let override_ = override_.filter(|o| !o.is_empty());
    // The candidate is resolved ONCE and what was judged is what is carried on: `(source, the real path, its stat)`. An override is resolved here too; the PATH search resolves each entry's file as
    // it goes, judges the whole chain, and stops at the first that passes.
    let (source, candidate): (&'static str, PathBuf) = if let Some(o) = override_ {
        if !iris_os::path::is_absolute_bytes(o.as_encoded_bytes()) {
            return Located::none(
                "env",
                format!(
                    "{ENV}={} is not an absolute path, so iris did not use it (a relative path would resolve against whatever directory the process started in)",
                    printable(&spell(o), 200)
                ),
            );
        }
        if o.to_str().is_none() {
            return Located::none("env", format!("{ENV}={} is not valid UTF-8, so iris did not use it (iris carries the path as text, and a guessed spelling must never be what runs)", printable(&spell(o), 200)));
        }
        // `os.path.realpath` drops a trailing slash and a `.` component lexically (a path that ends in the file itself and a slash is the file); `Path::components` does the same
        ("env", Path::new(o).components().collect())
    } else {
        let mut unsafe_dirs: Vec<String> = Vec::new();
        let mut chain_dirs: Vec<String> = Vec::new();
        let mut stuck_dirs: Vec<String> = Vec::new();
        let mut found: Option<(PathBuf, PathBuf, fs::Metadata)> = None;
        for dir in path_var.unwrap_or_default().as_encoded_bytes().split(|b| *b == b':') {
            if !iris_os::path::is_absolute_bytes(dir) {
                continue;
            }
            let dir = Path::new(files::name_from_bytes(dir));
            let probe = dir.join("ffmpeg");
            let Walked { real, through } = match walk_links(&probe) {
                Ok(w) => w,
                Err(Stop::Missing) => continue,
                Err(Stop::Failed(why)) => {
                    stuck_dirs.push(format!("{} ({why})", printable(&spell(dir.as_os_str()), 120)));
                    continue;
                }
            };
            let Ok(meta) = fs::metadata(&real) else { continue };
            if !(meta.is_file() && files::may_execute(&real)) {
                continue;
            }
            match judge_chain(dir, &meta, &through, ceiling) {
                Some(Unsafe::Own) => {
                    // A directory or a file ANYONE can write is not a place iris takes a program from by searching.
                    unsafe_dirs.push(spell(dir.as_os_str()));
                    continue;
                }
                Some(Unsafe::Chain(open)) => {
                    chain_dirs.push(format!("{} (under {})", printable(&spell(dir.as_os_str()), 120), printable(&spell(open.as_os_str()), 120)));
                    continue;
                }
                None => {}
            }
            found = Some((probe, real, meta));
            break;
        }
        match found {
            None => {
                let mut more = String::new();
                if !unsafe_dirs.is_empty() {
                    more.push_str(&format!(" (skipped a world-writable PATH entry that holds one: {})", unsafe_dirs.iter().map(|d| printable(d, 120)).collect::<Vec<_>>().join(", ")));
                }
                if !chain_dirs.is_empty() {
                    more.push_str(&format!(
                        " (skipped a PATH entry whose ffmpeg is in, under or linked into a directory that anyone can write: {})",
                        chain_dirs.join(", ")
                    ));
                }
                if !stuck_dirs.is_empty() {
                    more.push_str(&format!(" (skipped a PATH entry whose ffmpeg could not be followed to a file: {})", stuck_dirs.join(", ")));
                }
                return Located::none("PATH", format!("no `ffmpeg` on PATH{more} (set {ENV}=/absolute/path/to/ffmpeg to name one)"));
            }
            Some((probe, _, _)) if probe.to_str().is_none() => {
                return Located::none("PATH", format!("the `ffmpeg` the PATH search chose is at {}, which is not valid UTF-8, so iris did not use it (set {ENV}=/absolute/path/to/ffmpeg to name one)", printable(&spell(probe.as_os_str()), 200)));
            }
            Some((_, real, meta)) => return finish(real, &meta, "PATH"),
        }
    };
    // `realpath` then `stat`: a missing file is the stat's `FileNotFoundError`, as the Python's non-strict `realpath` leaves it to `os.stat`.
    let unseen = |e: &std::io::Error| Located::none(source, format!("{ENV}={}: iris cannot see anything there ({})", printable(&spell(candidate.as_os_str()), 200), pyos::class_of_error(e)));
    let real = match fs::canonicalize(&candidate) {
        Ok(r) => r,
        Err(e) => return unseen(&e),
    };
    let meta = match fs::metadata(&real) {
        Ok(m) => m,
        Err(e) => return unseen(&e),
    };
    finish(real, &meta, source)
}

/// The tail the override and the PATH search share: the resolved path must be UTF-8 and an executable regular file; its identity is the one read when it was judged.
fn finish(real: PathBuf, meta: &fs::Metadata, source: &'static str) -> Located {
    let Some(real_text) = real.to_str() else {
        return Located::none(source, format!("{} is not valid UTF-8, so iris did not use it", printable(&spell(real.as_os_str()), 200)));
    };
    if !meta.is_file() || !files::may_execute(&real) {
        return Located::none(source, format!("{} is not an executable file", printable(real_text, 200)));
    }
    let stamp = files::change_stamp(meta);
    let mtime_ns = stamp.mtime.saturating_mul(1_000_000_000).saturating_add(stamp.mtime_nsec);
    let (dev, ino) = files::file_identity(meta);
    Located { path: Some(real_text.to_string()), source, identity: Some(Identity { dev, ino, size: stamp.size, mtime_ns }), reason: None }
}

// ---------------------------------------------------------------------------
// The listings
// ---------------------------------------------------------------------------

/// `_RULE`: `^\s*-{2,}\s*$`.
fn is_rule(line: &str) -> bool {
    let rest = line.trim_start_matches(pystr::is_space);
    let dashes = rest.bytes().take_while(|b| *b == b'-').count();
    dashes >= 2 && rest[dashes..].chars().all(pystr::is_space)
}

/// `_ROW`: `^\s*([A-Za-z.]{1,8})\s+([A-Za-z0-9_][A-Za-z0-9_,.+\-]*)(?:\s|$)`, group 2. A flag run of nine or more is no match; the name must be the whole run up to a space or the end.
fn row_names(line: &str) -> Option<&str> {
    let rest = line.trim_start_matches(pystr::is_space);
    let flags = rest.bytes().take_while(|b| b.is_ascii_alphabetic() || *b == b'.').count();
    if !(1..=8).contains(&flags) {
        return None;
    }
    let after = &rest[flags..];
    let spaced = after.trim_start_matches(pystr::is_space);
    if spaced.len() == after.len() {
        return None;
    }
    let first = *spaced.as_bytes().first()?;
    if !(first.is_ascii_alphanumeric() || first == b'_') {
        return None;
    }
    let len = spaced.bytes().take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b',' | b'.' | b'+' | b'-')).count();
    match spaced[len..].chars().next() {
        None => Some(&spaced[..len]),
        Some(c) if pystr::is_space(c) => Some(&spaced[..len]),
        Some(_) => None,
    }
}

/// `_FILTER_ROW`: `^\s*[TSC.]{3}\s+([A-Za-z0-9_]+)\s+\S*->\S*(?:\s|$)`, group 1: three flag characters, a name and an input->output spec. `-filters` prints NO rule line (measured, 7.0.2).
fn filter_row_name(line: &str) -> Option<&str> {
    let rest = line.trim_start_matches(pystr::is_space);
    let flags = rest.get(..3)?;
    if !flags.bytes().all(|b| matches!(b, b'T' | b'S' | b'C' | b'.')) {
        return None;
    }
    let after = &rest[3..];
    let name_at = after.trim_start_matches(pystr::is_space);
    if name_at.len() == after.len() {
        return None;
    }
    let len = name_at.bytes().take_while(|b| b.is_ascii_alphanumeric() || *b == b'_').count();
    if len == 0 {
        return None;
    }
    let after_name = &name_at[len..];
    let spec_at = after_name.trim_start_matches(pystr::is_space);
    if spec_at.len() == after_name.len() {
        return None;
    }
    let spec = spec_at.split(pystr::is_space).next().unwrap_or("");
    spec.contains("->").then_some(&name_at[..len])
}

/// `parse_listing`: the names a `-demuxers`-style listing carries, or `None` when it is unreadable.
///
/// Rows are read only AFTER the `---` rule (the legend above it is not a list of names), a comma list (`mov,mp4,m4a,3gp,3g2,mj2`) is split, and unparseable lines are skipped. `None` is "I could not
/// read this", never an empty capable set: a listing with a rule and no rows is the empty set.
#[must_use]
pub fn parse_listing(raw: &str) -> Option<BTreeSet<String>> {
    parse_listing_with(raw, Bounds::default().max_names)
}

/// [`parse_listing`] with the cap on names given (`MAX_NAMES`, which the Python reads at call time).
#[must_use]
pub fn parse_listing_with(raw: &str, max_names: usize) -> Option<BTreeSet<String>> {
    let lines = splitlines(raw);
    let Some(rule) = lines.iter().position(|l| is_rule(l)) else {
        // No rule: only the filter listing is shaped so, and a line must carry its input->output spec.
        let names: BTreeSet<String> = lines.iter().filter_map(|l| filter_row_name(l)).map(str::to_string).collect();
        if names.is_empty() {
            return None;
        }
        return Some(names.into_iter().take(max_names).collect());
    };
    let mut names = BTreeSet::new();
    for line in &lines[rule + 1..] {
        let Some(group) = row_names(line) else { continue };
        for name in group.split(',') {
            if !name.is_empty() {
                names.insert(name.to_string());
                if names.len() >= max_names {
                    return Some(names);
                }
            }
        }
    }
    Some(names)
}

/// The five lists `detect` reads, `None` for one it could not read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lists {
    pub demuxers: Option<BTreeSet<String>>,
    pub muxers: Option<BTreeSet<String>>,
    pub decoders: Option<BTreeSet<String>>,
    pub encoders: Option<BTreeSet<String>>,
    pub filters: Option<BTreeSet<String>>,
}

#[derive(Clone, Copy)]
enum Key {
    Demuxers,
    Muxers,
    Decoders,
    Encoders,
    Filters,
}

impl Key {
    /// `key[:-1]`: the word for one entry.
    fn singular(self) -> &'static str {
        match self {
            Key::Demuxers => "demuxer",
            Key::Muxers => "muxer",
            Key::Decoders => "decoder",
            Key::Encoders => "encoder",
            Key::Filters => "filter",
        }
    }
}

impl Lists {
    fn get(&self, key: Key) -> Option<&BTreeSet<String>> {
        match key {
            Key::Demuxers => self.demuxers.as_ref(),
            Key::Muxers => self.muxers.as_ref(),
            Key::Decoders => self.decoders.as_ref(),
            Key::Encoders => self.encoders.as_ref(),
            Key::Filters => self.filters.as_ref(),
        }
    }
}

/// Decoders that can read a supplied audio track (one is needed by `aac` and `loudnorm`): `AUDIO_DECODERS`.
pub const AUDIO_DECODERS: [&str; 8] = ["pcm_s16le", "aac", "mp3", "opus", "libopus", "vorbis", "libvorbis", "flac"];

/// What one entry of `NEEDS` wants from a list: one name, or any of several.
enum Want {
    One(&'static str),
    AnyOf(&'static [&'static str]),
}

/// `NEEDS[use]`: what each use needs from `detect()`, in the Python's order.
fn needs(use_: Use) -> Vec<(Key, Want)> {
    let audio = || (Key::Decoders, Want::AnyOf(&AUDIO_DECODERS));
    match use_ {
        Use::Remux => vec![(Key::Demuxers, Want::One("mp4")), (Key::Muxers, Want::One("mp4"))],
        Use::Aac => vec![(Key::Encoders, Want::One("aac")), (Key::Muxers, Want::One("mp4")), audio()],
        Use::Loudnorm => vec![(Key::Encoders, Want::One("aac")), (Key::Muxers, Want::One("mp4")), audio(), (Key::Filters, Want::One("loudnorm"))],
    }
}

/// `{use: bool}` in `USES` order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Caps {
    pub remux: bool,
    pub loudnorm: bool,
    pub aac: bool,
}

impl Caps {
    #[must_use]
    pub fn get(&self, use_: Use) -> bool {
        match use_ {
            Use::Remux => self.remux,
            Use::Loudnorm => self.loudnorm,
            Use::Aac => self.aac,
        }
    }

    #[must_use]
    pub fn any(&self) -> bool {
        self.remux || self.loudnorm || self.aac
    }
}

/// `_decide`: `(capabilities, {use: [what is missing]})` from the parsed lists (`None` means unread). Only a use that lacks something has an entry in the second, in `USES` order.
#[must_use]
pub fn decide(lists: &Lists) -> (Caps, Vec<(Use, Vec<String>)>) {
    let mut caps = Caps::default();
    let mut missing = Vec::new();
    for use_ in Use::ALL {
        let mut gone = Vec::new();
        for (key, wanted) in needs(use_) {
            let names: Vec<&str> = match wanted {
                Want::One(n) => vec![n],
                Want::AnyOf(ns) => ns.to_vec(),
            };
            match lists.get(key) {
                None => gone.push(format!("{} list unreadable", key.singular())),
                Some(have) if !names.iter().any(|n| have.contains(*n)) => {
                    if names.len() == 1 {
                        gone.push(format!("{} {}", key.singular(), names[0]));
                    } else {
                        gone.push(format!("a {} for supplied audio (one of {})", key.singular(), names.join(", ")));
                    }
                }
                Some(_) => {}
            }
        }
        let ok = gone.is_empty();
        match use_ {
            Use::Remux => caps.remux = ok,
            Use::Loudnorm => caps.loudnorm = ok,
            Use::Aac => caps.aac = ok,
        }
        if !ok {
            missing.push((use_, gone));
        }
    }
    (caps, missing)
}

// ---------------------------------------------------------------------------
// Detection
// ---------------------------------------------------------------------------

/// `detect()`'s answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Detected {
    /// It ran and identified itself as ffmpeg (the capabilities say what it can do).
    pub available: bool,
    /// `ok`, `absent`, `will-not-run`, `unidentified` or `unprobed`.
    pub state: &'static str,
    pub path: Option<String>,
    pub source: &'static str,
    pub version: Option<String>,
    pub version_line: Option<String>,
    pub identity: Option<Identity>,
    pub capabilities: Caps,
    pub missing: Vec<(Use, Vec<String>)>,
    pub demuxers: BTreeSet<String>,
    pub reason: Option<String>,
}

impl Detected {
    /// Is `demuxer` among the demuxers this build lists?
    #[must_use]
    pub fn has_demuxer(&self, demuxer: Demuxer) -> bool {
        self.demuxers.contains(demuxer.name())
    }

    /// What `use_` lacks (`missing[use]`), empty for a use it can do.
    #[must_use]
    pub fn missing_of(&self, use_: Use) -> &[String] {
        self.missing.iter().find(|(u, _)| *u == use_).map_or(&[], |(_, g)| g.as_slice())
    }
}

/// `_blank`: an answer for a binary that is absent or did not probe.
pub fn blank(loc: &Located, state: &'static str, reason: String) -> Detected {
    Detected {
        available: false,
        state,
        path: loc.path.clone(),
        source: loc.source,
        version: None,
        version_line: None,
        identity: loc.identity.clone(),
        capabilities: Caps::default(),
        missing: Vec::new(),
        demuxers: BTreeSet::new(),
        reason: Some(reason),
    }
}

const LIST_FLAGS: [&str; 5] = ["-demuxers", "-muxers", "-decoders", "-encoders", "-filters"];

/// The cache: one detection per process, keyed on the file's identity (`_CACHE`).
static CACHE: Mutex<Option<((String, Identity), Detected)>> = Mutex::new(None);

/// `reset`: forget the cached detection (a test, or an operator who just installed one).
pub fn reset() {
    *CACHE.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
}

/// `detect(refresh)`: what this box's ffmpeg can do, by capability. Cached per process, keyed on the file's identity. Never panics, never launches a browser.
///
/// `env` supplies the test clock (an armed one is `unprobed`: the probe spawns ffmpeg and bounds it on readings, which are virtual under it, and the answer is never cached) and the temporary directory
/// the probe works in; `IRIS_FFMPEG` and `PATH` are the process's own ([`locate`]).
pub fn detect(env: &dyn Env, refresh: bool) -> Detected {
    detect_located(env, refresh, &locate(), &Bounds::default())
}

/// [`detect`] over a located binary and chosen bounds (a test names both).
pub fn detect_located(env: &dyn Env, refresh: bool, loc: &Located, bounds: &Bounds) -> Detected {
    let (Some(path), Some(identity)) = (&loc.path, &loc.identity) else {
        return blank(loc, "absent", loc.reason.clone().unwrap_or_default());
    };
    if testclock::arm(env).is_some() {
        return blank(loc, "unprobed", testclock::refusal("run ffmpeg"));
    }
    let key = (path.clone(), identity.clone());
    if !refresh {
        let cache = CACHE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((k, v)) = cache.as_ref() {
            if *k == key {
                return v.clone();
            }
        }
    }
    let tmp = match dirs::temp_dir(env) {
        Ok(t) => t,
        Err(e) => {
            let class = if matches!(e, dirs::TempDirError::NoUsableCandidate) { "FileNotFoundError" } else { "OSError" };
            return blank(loc, "unprobed", format!("iris could not make a private directory to probe in ({class})"));
        }
    };
    let value = probe(loc, Path::new(&tmp), bounds);
    *CACHE.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some((key, value.clone()));
    value
}

/// `_probe`: run `-version` and the five list commands of the binary `loc` names, in a private directory made in `tmp` and removed afterwards.
#[must_use]
pub fn probe(loc: &Located, tmp: &Path, bounds: &Bounds) -> Detected {
    let Some(path) = loc.path.as_deref() else { return blank(loc, "absent", loc.reason.clone().unwrap_or_default()) };
    let work = match ProfileDir::create_prefixed(tmp, "iris-ffmpeg-") {
        Ok(w) => w,
        Err(e) => return blank(loc, "unprobed", format!("iris could not make a private directory to probe in ({})", pyos::class_of_error(&e))),
    };
    let cap = bounds.listing_cap;
    let version = run(bounds, &[path.to_string(), "-nostdin".into(), "-hide_banner".into(), "-version".into()], work.path(), bounds.probe_timeout_s, cap, cap);
    if version.state != RunState::Exited {
        return blank(loc, "will-not-run", format!("{} did not answer -version ({})", printable(path, 200), version.state.name()));
    }
    if version.status != Some(0) {
        let status = version.status.map_or_else(|| "None".to_string(), |s| s.to_string());
        let why = reason_of(bounds, &version.stderr);
        return blank(loc, "will-not-run", format!("{} exited {status}: {}", printable(path, 200), if why.is_empty() { "no message" } else { &why }));
    }
    let text = String::from_utf8_lossy(&version.stdout);
    let first = splitlines(strip(&text)).first().copied().unwrap_or("");
    let words = split_ws(first);
    if words.len() < 3 || words[0] != "ffmpeg" || words[1] != "version" {
        return blank(
            loc,
            "unidentified",
            format!("{} ran but did not identify itself as ffmpeg (-version printed {})", printable(path, 200), pystr::str_repr(&printable(first, 80))),
        );
    }
    let version_line = printable(first, 200);
    let mut lists = Lists::default();
    let mut why: Vec<String> = Vec::new();
    for flag in LIST_FLAGS {
        let got = run(bounds, &[path.to_string(), "-nostdin".into(), "-hide_banner".into(), flag.into()], work.path(), bounds.probe_timeout_s, cap, cap);
        let mut parsed = None;
        if got.state == RunState::Timeout {
            why.push(format!("{flag} did not answer within {}s", pct_g(bounds.probe_timeout_s)));
        } else if got.state == RunState::OverCap {
            why.push(format!("{flag} printed more than {} bytes", bounds.listing_cap));
        } else if got.state != RunState::Exited || got.status != Some(0) {
            let reason = reason_of(bounds, &got.stderr);
            why.push(format!("{flag} failed ({})", if reason.is_empty() { got.state.name().to_string() } else { reason }));
        } else {
            parsed = parse_listing_with(&String::from_utf8_lossy(&got.stdout), bounds.max_names);
            if parsed.is_none() {
                why.push(format!("{flag} printed a listing iris could not read"));
            }
        }
        match flag {
            "-demuxers" => lists.demuxers = parsed,
            "-muxers" => lists.muxers = parsed,
            "-decoders" => lists.decoders = parsed,
            "-encoders" => lists.encoders = parsed,
            _ => lists.filters = parsed,
        }
    }
    let (capabilities, missing) = decide(&lists);
    let reason = if capabilities.any() {
        None
    } else if why.is_empty() {
        let lacks: Vec<String> = Use::ALL.iter().filter_map(|u| missing.iter().find(|(m, _)| m == u).map(|(m, g)| format!("{}: {}", m.name(), g.join(", ")))).collect();
        Some(format!("this ffmpeg lacks what every use needs ({})", lacks.join(", ")))
    } else {
        Some(why.join("; "))
    };
    Detected {
        available: true,
        state: "ok",
        path: Some(path.to_string()),
        source: loc.source,
        version: Some(printable(words[2], 64)),
        version_line: Some(version_line),
        identity: loc.identity.clone(),
        capabilities,
        missing,
        demuxers: lists.demuxers.clone().unwrap_or_default(),
        reason,
    }
}

fn uint(n: u64) -> Value {
    i64::try_from(n).map_or_else(|_| Value::int_from_decimal(&n.to_string()).unwrap_or(Value::Null), Value::Int)
}

fn text_or_null(s: Option<&String>) -> Value {
    s.map_or(Value::Null, |s| Value::Str(s.clone()))
}

/// `public(found)`: [`detect`]'s answer as the JSON a doctor line or a result carries (keys in the Python's order; the demuxer set is not part of it).
#[must_use]
pub fn public(found: &Detected) -> Value {
    let caps = Value::Dict(Use::ALL.iter().map(|u| (u.name().to_string(), Value::Bool(found.capabilities.get(*u)))).collect());
    let missing = Value::Dict(found.missing.iter().map(|(u, g)| (u.name().to_string(), Value::List(g.iter().map(|s| Value::Str(s.clone())).collect()))).collect());
    let identity = found.identity.as_ref().map_or(Value::Null, |i| {
        Value::Dict(vec![
            ("dev".into(), uint(i.dev)),
            ("ino".into(), uint(i.ino)),
            ("size".into(), uint(i.size)),
            ("mtime_ns".into(), Value::Int(i.mtime_ns)),
        ])
    });
    Value::Dict(vec![
        ("available".into(), Value::Bool(found.available)),
        ("state".into(), Value::Str(found.state.to_string())),
        ("path".into(), text_or_null(found.path.as_ref())),
        ("source".into(), Value::Str(found.source.to_string())),
        ("version".into(), text_or_null(found.version.as_ref())),
        ("version_line".into(), text_or_null(found.version_line.as_ref())),
        ("capabilities".into(), caps),
        ("missing".into(), missing),
        ("reason".into(), text_or_null(found.reason.as_ref())),
        ("identity".into(), identity),
    ])
}

