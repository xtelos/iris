//! P8-48 stage 1: finding `ffmpeg` (`iris_media::ffmpeg::detect::locate_in`) and probing it (`detect_located`), on stand-in programs and private trees. The process's own `IRIS_FFMPEG` and `PATH`
//! are never read or changed: every case names both.
//!
//! The frozen module's rules, held here: an override is an absolute path to an executable regular file or it is refused with a sentence; the PATH search skips an empty entry, a relative one, a
//! world-writable directory and a world-writable `ffmpeg` and says which, then goes on to a safe entry; what it skipped is never RUN; the values are read as OS strings, so a non-UTF-8 override is
//! refused by name and never read as unset.

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use iris_media::cut::util::printable;
use iris_media::ffmpeg::detect::{detect_located, locate_in, locate_in_below, probe, reset, Located};
use iris_media::ffmpeg::{Bounds, Use};

/// The scratch trees live under the crate's own target tmp directory, never under `/tmp`: since D-20a the PATH search judges every directory up to `/` and a sticky `/tmp` fails it.
///
/// MEASURED on the box this was written on: `CARGO_TARGET_TMPDIR` is `<checkout>/rust/target/tmp` and the checkout sits under a parent directory that is `0777` there (the checkout's own
/// directories are `0775`, the home directory is `0750`). So a "safe" tree cannot pass the literal rule on that box, and the cases that need one go through `locate_in_below`, which judges the tree
/// BELOW the target tmp directory (all of it built here, with the modes each case names) and nothing above it. The cases that need the real walk to reach `/` use the real `locate_in`.
const BASE: &str = env!("CARGO_TARGET_TMPDIR");

struct Scratch(PathBuf);

impl Scratch {
    /// [`locate_in_below`] this crate's target tmp directory: the search judges the scratch tree and not the checkout above it.
    fn locate(&self, override_: Option<&OsStr>, path: Option<&OsStr>) -> Located {
        locate_in_below(override_, path, &PathBuf::from(BASE).canonicalize().unwrap())
    }

    fn new(tag: &str) -> Scratch {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        fs::create_dir_all(BASE).unwrap();
        let dir = PathBuf::from(BASE).join(format!("iris-ffdetect-{tag}-{}-{}", std::process::id(), NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        Scratch(dir.canonicalize().unwrap())
    }
    fn dir(&self, name: &str, mode: u32) -> PathBuf {
        let d = self.0.join(name);
        fs::create_dir_all(&d).unwrap();
        fs::set_permissions(&d, fs::Permissions::from_mode(mode)).unwrap();
        d
    }
    /// A file `name` in `dir` with `body` and `mode`.
    fn file(&self, dir: &Path, name: &str, body: &str, mode: u32) -> PathBuf {
        let p = dir.join(name);
        fs::write(&p, body).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
        p
    }
    /// A tmp directory for the probe's own private directories, and an `Env` that names it.
    fn env(&self) -> HashMap<String, String> {
        let t = self.dir("tmp", 0o700);
        HashMap::from([("TMPDIR".to_string(), t.to_string_lossy().into_owned())])
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn os(p: &Path) -> OsString {
    p.as_os_str().to_owned()
}

/// A path as the product names it in a sentence: each directory it names is cut at `limit` characters (`printable`: 120 for the PATH entries it skipped, 200 for the one it chose or the
/// override), so a checkout whose path is long enough to be cut says the same thing the sentence does. The tests compare THIS, never the raw `display()`, so they pass in any checkout.
fn said(p: &Path, limit: usize) -> String {
    printable(&p.display().to_string(), limit)
}

fn path_of(dirs: &[&Path]) -> OsString {
    let mut out = Vec::new();
    for (i, d) in dirs.iter().enumerate() {
        if i > 0 {
            out.push(b':');
        }
        out.extend_from_slice(d.as_os_str().as_bytes());
    }
    OsString::from_vec(out)
}

fn reason(loc: &Located) -> &str {
    loc.reason.as_deref().expect("a refusal carries its reason")
}

// ---------------------------------------------------------------------------
// the override
// ---------------------------------------------------------------------------

#[test]
fn an_override_is_an_absolute_path_to_an_executable_regular_file() {
    let s = Scratch::new("override");
    let bin = s.dir("bin", 0o755);
    let good = s.file(&bin, "ffmpeg-real", "#!/bin/sh\n", 0o755);
    let loc = locate_in(Some(&os(&good)), None);
    assert_eq!((loc.path.as_deref(), loc.source, loc.reason.as_deref()), (Some(good.to_str().unwrap()), "env", None), "{loc:?}");
    let meta = fs::metadata(&good).unwrap();
    let id = loc.identity.expect("an identity");
    assert_eq!((id.dev, id.ino, id.size), (meta.dev(), meta.ino(), meta.size()));
    assert_eq!(id.mtime_ns, meta.mtime() * 1_000_000_000 + meta.mtime_nsec());

    // relative: never resolved against the working directory
    let rel = locate_in(Some(OsStr::new("ffmpeg")), None);
    assert_eq!((rel.path.as_deref(), rel.source), (None, "env"));
    assert!(reason(&rel).starts_with("IRIS_FFMPEG=ffmpeg is not an absolute path, so iris did not use it"), "{}", reason(&rel));
    // a directory, a file that is not executable, and a path with nothing there
    let dir_loc = locate_in(Some(&os(&bin)), None);
    assert_eq!(reason(&dir_loc), format!("{} is not an executable file", said(&bin, 200)));
    let plain = s.file(&bin, "plain", "x", 0o644);
    assert_eq!(reason(&locate_in(Some(&os(&plain)), None)), format!("{} is not an executable file", said(&plain, 200)));
    let missing = bin.join("missing");
    assert_eq!(reason(&locate_in(Some(&os(&missing)), None)), format!("IRIS_FFMPEG={}: iris cannot see anything there (FileNotFoundError)", said(&missing, 200)));
    // a symlink resolves to its real file, which is what is recorded
    let link = bin.join("link");
    symlink(&good, &link).unwrap();
    assert_eq!(locate_in(Some(&os(&link)), None).path.as_deref(), Some(good.to_str().unwrap()));
    // the override wins over a PATH that holds another one
    let other = s.dir("other", 0o755);
    let decoy = s.file(&other, "ffmpeg", "#!/bin/sh\n", 0o755);
    let both = locate_in(Some(&os(&good)), Some(&os(&other)));
    assert_eq!((both.path.as_deref(), both.source), (Some(good.to_str().unwrap()), "env"));
    assert_ne!(both.path.as_deref(), decoy.to_str());
}

#[test]
fn an_empty_override_is_unset_and_a_path_that_is_not_utf8_is_refused_by_name_never_read_as_unset() {
    let s = Scratch::new("utf8");
    let bin = s.dir("bin", 0o755);
    let good = s.file(&bin, "ffmpeg", "#!/bin/sh\n", 0o755);
    // empty is unset, as the Python's `or ""`: the PATH search runs
    let loc = s.locate(Some(OsStr::new("")), Some(&os(&bin)));
    assert_eq!((loc.path.as_deref(), loc.source), (Some(good.to_str().unwrap()), "PATH"));
    // not UTF-8: refused, source env, the sentence names the variable, and the PATH that holds a good one is NOT used in its place
    let mut bytes = b"/opt/ff\xffmpeg".to_vec();
    bytes.extend_from_slice(b"/bin");
    let bad = OsString::from_vec(bytes);
    assert!(bad.to_str().is_none());
    let loc = locate_in(Some(&bad), Some(&os(&bin)));
    assert_eq!((loc.path.as_deref(), loc.source), (None, "env"), "{loc:?}");
    assert!(reason(&loc).starts_with("IRIS_FFMPEG=/opt/ff\\xffmpeg/bin is not valid UTF-8, so iris did not use it"), "{}", reason(&loc));
    // a non-UTF-8 RELATIVE value is judged relative first (the Python's order), and is still a refusal
    let rel = locate_in(Some(OsStr::from_bytes(b"ff\xff")), Some(&os(&bin)));
    assert_eq!(rel.path, None);
    assert!(reason(&rel).contains("is not an absolute path"), "{}", reason(&rel));
    // a symlink whose target is not UTF-8 is refused too
    let target = bin.join(OsStr::from_bytes(b"real\xfe"));
    fs::write(&target, "#!/bin/sh\n").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
    let link = bin.join("link-to-odd");
    symlink(&target, &link).unwrap();
    let loc = locate_in(Some(&os(&link)), None);
    assert_eq!(loc.path, None);
    assert!(reason(&loc).contains("is not valid UTF-8, so iris did not use it"), "{}", reason(&loc));
}

// ---------------------------------------------------------------------------
// the PATH search
// ---------------------------------------------------------------------------

#[test]
fn the_search_skips_empty_relative_and_non_executable_entries_and_takes_the_first_safe_one() {
    let s = Scratch::new("search");
    let noexec = s.dir("noexec", 0o755);
    s.file(&noexec, "ffmpeg", "#!/bin/sh\n", 0o644);
    let empty = s.dir("empty", 0o755);
    let first = s.dir("first", 0o755);
    let first_bin = s.file(&first, "ffmpeg", "#!/bin/sh\n", 0o755);
    let second = s.dir("second", 0o755);
    s.file(&second, "ffmpeg", "#!/bin/sh\n", 0o755);
    // a RELATIVE entry that does resolve (from this process's directory) to a directory holding an ffmpeg, which a `.` in a PATH would run
    let cwd = std::env::current_dir().unwrap();
    let up = "../".repeat(cwd.components().count() - 1);
    let relative = PathBuf::from(format!("{up}{}", second.to_str().unwrap().trim_start_matches('/')));
    assert!(relative.join("ffmpeg").is_file(), "the relative entry really does reach a program from here");
    let mut path = Vec::new();
    for part in [OsStr::new(""), OsStr::new("."), relative.as_os_str(), noexec.as_os_str(), empty.as_os_str(), first.as_os_str(), second.as_os_str()] {
        path.extend_from_slice(part.as_bytes());
        path.push(b':');
    }
    let loc = s.locate(None, Some(&OsString::from_vec(path)));
    assert_eq!((loc.path.as_deref(), loc.source, loc.reason.as_deref()), (Some(first_bin.to_str().unwrap()), "PATH", None), "{loc:?}");
    // no PATH at all, and a PATH with nothing in it
    for none in [None, Some(OsString::from(""))] {
        let loc = s.locate(None, none.as_deref());
        assert_eq!((loc.path.as_deref(), loc.source), (None, "PATH"));
        assert_eq!(reason(&loc), "no `ffmpeg` on PATH (set IRIS_FFMPEG=/absolute/path/to/ffmpeg to name one)");
    }
}

#[test]
fn a_world_writable_directory_and_a_world_writable_binary_are_each_skipped_named_and_never_run() {
    let s = Scratch::new("unsafe");
    let marker = s.0.join("ran");
    let trap = format!("#!/bin/sh\necho ran >> {}\n", marker.display());
    let open_dir = s.dir("open-dir", 0o777);
    s.file(&open_dir, "ffmpeg", &trap, 0o755);
    let open_file_dir = s.dir("open-file", 0o755);
    s.file(&open_file_dir, "ffmpeg", &trap, 0o777);
    let safe = s.dir("safe", 0o755);
    let safe_bin = s.file(&safe, "ffmpeg", "#!/bin/sh\necho ffmpeg version 7.0.2 test\n", 0o755);
    // both unsafe entries first: the search goes ON to the safe one
    let loc = s.locate(None, Some(&path_of(&[&open_dir, &open_file_dir, &safe])));
    assert_eq!(loc.path.as_deref(), safe_bin.to_str(), "{loc:?}");
    // with nothing safe after them, the refusal NAMES both, in order
    let loc = s.locate(None, Some(&path_of(&[&open_dir, &open_file_dir])));
    assert_eq!(loc.path, None);
    assert_eq!(
        reason(&loc),
        format!("no `ffmpeg` on PATH (skipped a world-writable PATH entry that holds one: {}, {}) (set IRIS_FFMPEG=/absolute/path/to/ffmpeg to name one)", said(&open_dir, 120), said(&open_file_dir, 120))
    );
    // probing what was found runs the safe one only
    let env = s.env();
    reset();
    let found = detect_located(&env, true, &s.locate(None, Some(&path_of(&[&open_dir, &open_file_dir, &safe]))), &Bounds::default());
    assert_eq!(found.path.as_deref(), safe_bin.to_str());
    assert!(!marker.exists(), "neither the world-writable directory's ffmpeg nor the world-writable file was ever run");
    // CONTROL: the trap does fire when it is run, so its silence above means something
    let trap_path = open_dir.join("ffmpeg");
    let status = std::process::Command::new(&trap_path).status().unwrap();
    assert!(status.success() && marker.exists(), "the trap is live");
    // an entry that is merely a sticky shared directory is still world-writable, and a world-writable binary reached through a SYMLINK is judged by what it points at
    let linked = s.dir("linked", 0o755);
    symlink(open_file_dir.join("ffmpeg"), linked.join("ffmpeg")).unwrap();
    assert_eq!(s.locate(None, Some(&path_of(&[&linked]))).path, None);
}

#[test]
fn a_path_entry_that_is_not_utf8_is_refused_by_name_only_when_it_is_the_one_that_would_run() {
    let s = Scratch::new("oddpath");
    let odd_empty = s.0.join(OsStr::from_bytes(b"odd\xff-empty"));
    fs::create_dir_all(&odd_empty).unwrap();
    fs::set_permissions(&odd_empty, fs::Permissions::from_mode(0o755)).unwrap();
    let odd = s.0.join(OsStr::from_bytes(b"odd\xff"));
    fs::create_dir_all(&odd).unwrap();
    fs::set_permissions(&odd, fs::Permissions::from_mode(0o755)).unwrap();
    s.file(&odd, "ffmpeg", "#!/bin/sh\n", 0o755);
    let safe = s.dir("safe", 0o755);
    let safe_bin = s.file(&safe, "ffmpeg", "#!/bin/sh\n", 0o755);
    // one that holds nothing is passed over
    assert_eq!(s.locate(None, Some(&path_of(&[&odd_empty, &safe]))).path.as_deref(), safe_bin.to_str());
    // one that holds the program the search would choose is a refusal that says so, and does not fall through to the next entry
    let loc = s.locate(None, Some(&path_of(&[&odd, &safe])));
    assert_eq!((loc.path.as_deref(), loc.source), (None, "PATH"));
    assert!(reason(&loc).contains("is not valid UTF-8, so iris did not use it") && reason(&loc).contains("\\xff"), "{}", reason(&loc));
}

// D-20a (1): the whole chain is judged (P8-48 security audit, finding 1). The frozen Python looks at the entry and the file only; each shape below ran planted code through it.

/// A trap that records that it ran, in `marker`.
fn trap(marker: &Path) -> String {
    format!("#!/bin/sh\necho ran >> {}\n", marker.display())
}

#[test]
fn a_directory_whose_path_is_longer_than_the_sentence_allows_is_named_cut_and_never_run() {
    // The product cuts each directory it names at 120 characters, so a long checkout (or a deep TMPDIR) changes the sentence. This case is that length on purpose, so it holds in every checkout.
    let s = Scratch::new("long");
    let marker = s.0.join("ran");
    let long = s.dir(&"d".repeat(150), 0o755);
    let open_dir = long.join("open-dir");
    fs::create_dir_all(&open_dir).unwrap();
    fs::set_permissions(&open_dir, fs::Permissions::from_mode(0o777)).unwrap();
    s.file(&open_dir, "ffmpeg", &trap(&marker), 0o755);
    let loc = s.locate(None, Some(&os(&open_dir)));
    assert_eq!(loc.path, None, "{loc:?}");
    let full = open_dir.display().to_string();
    assert!(full.chars().count() > 120, "the fixture is longer than the cut");
    let cut = said(&open_dir, 120);
    assert_ne!(cut, full, "the product cut the path");
    assert!(cut.contains("(+") && cut.ends_with("chars)"), "{cut}");
    assert_eq!(
        reason(&loc),
        format!("no `ffmpeg` on PATH (skipped a world-writable PATH entry that holds one: {cut}) (set IRIS_FFMPEG=/absolute/path/to/ffmpeg to name one)")
    );
    assert!(!reason(&loc).contains(&full), "the whole path is not in the sentence");
    assert!(!marker.exists(), "never run");
}

#[test]
fn a_link_into_a_world_writable_directory_is_skipped_named_and_never_run() {
    // SHAPE A: a 0755 entry whose `ffmpeg` is a symlink into a 0777 directory. The attacker replaces the file the link names.
    let s = Scratch::new("shape-a");
    let marker = s.0.join("ran");
    let open = s.dir("open", 0o777);
    s.file(&open, "ffmpeg", &trap(&marker), 0o755);
    let entry = s.dir("entry", 0o755);
    symlink(open.join("ffmpeg"), entry.join("ffmpeg")).unwrap();
    let safe = s.dir("safe", 0o755);
    let safe_bin = s.file(&safe, "ffmpeg", "#!/bin/sh\necho ffmpeg version 7.0.2 test\n", 0o755);
    let loc = s.locate(None, Some(&path_of(&[&entry])));
    assert_eq!(loc.path, None, "{loc:?}");
    assert_eq!(
        reason(&loc),
        format!("no `ffmpeg` on PATH (skipped a PATH entry whose ffmpeg is in, under or linked into a directory that anyone can write: {} (under {})) (set IRIS_FFMPEG=/absolute/path/to/ffmpeg to name one)", said(&entry, 120), said(&open, 120))
    );
    // the search goes ON, and what is probed is the safe one, never the planted one
    let found = detect_located(&s.env(), true, &s.locate(None, Some(&path_of(&[&entry, &safe]))), &Bounds::default());
    assert_eq!(found.path.as_deref(), safe_bin.to_str());
    assert!(!marker.exists(), "the planted program was never run");
    // CONTROL: the trap is live
    assert!(std::process::Command::new(open.join("ffmpeg")).status().unwrap().success() && marker.exists());
}

#[test]
fn an_entry_under_a_world_writable_parent_is_skipped_named_and_never_run() {
    // SHAPE B: a 0755 entry whose PARENT is 0777 (the attacker renames the entry away and puts one of their own in its place), and a 1777 parent: sticky does not excuse it
    for (tag, mode) in [("shape-b", 0o777), ("shape-b-sticky", 0o1777)] {
        let s = Scratch::new(tag);
        let marker = s.0.join("ran");
        let parent = s.dir("parent", mode);
        let entry = parent.join("bin");
        fs::create_dir_all(&entry).unwrap();
        fs::set_permissions(&entry, fs::Permissions::from_mode(0o755)).unwrap();
        s.file(&entry, "ffmpeg", &trap(&marker), 0o755);
        let loc = s.locate(None, Some(&path_of(&[&entry])));
        assert_eq!(loc.path, None, "{tag}: {loc:?}");
        // (the sentence bounds each path it names, and this tree's paths are long: the cause is named, not spelled in full)
        assert!(reason(&loc).starts_with("no `ffmpeg` on PATH (skipped a PATH entry whose ffmpeg is in, under or linked into a directory that anyone can write: ") && reason(&loc).contains(" (under "), "{tag}: {}", reason(&loc));
        let found = detect_located(&s.env(), true, &loc, &Bounds::default());
        assert_eq!(found.path, None);
        assert!(!marker.exists(), "{tag}: never run");
    }
}

#[test]
fn a_path_entry_that_is_a_link_is_judged_where_it_leads_and_where_its_file_really_is() {
    let s = Scratch::new("chain");
    // the entry's own chain is clean, and it is a link to a directory that sits under a 0777 one
    let open = s.dir("open", 0o777);
    let real_dir = open.join("real");
    fs::create_dir_all(&real_dir).unwrap();
    fs::set_permissions(&real_dir, fs::Permissions::from_mode(0o755)).unwrap();
    s.file(&real_dir, "ffmpeg", "#!/bin/sh\n", 0o755);
    let clean = s.dir("clean", 0o755);
    let via = clean.join("via");
    symlink(&real_dir, &via).unwrap();
    let loc = s.locate(None, Some(&path_of(&[&via])));
    assert_eq!(loc.path, None, "{loc:?}");
    assert!(reason(&loc).contains(&format!("(under {})", said(&open, 120))), "{}", reason(&loc));
    // and a file whose REAL directory chain is clean is taken however the entry reaches it: the link's own directory is clean, the target's is clean
    let target_dir = s.dir("target", 0o755);
    let target = s.file(&target_dir, "ffmpeg-real", "#!/bin/sh\n", 0o755);
    let entry = s.dir("entry-ok", 0o755);
    symlink(&target, entry.join("ffmpeg")).unwrap();
    let ok = s.locate(None, Some(&path_of(&[&entry])));
    assert_eq!(ok.path.as_deref(), target.to_str(), "what is carried on is the resolved file, which is what is run: {ok:?}");
}

/// `entry/ffmpeg` -> ... -> a link chain of `links` hops (the first is `entry/ffmpeg` itself), each in `entry`, ending at `real_file`. Returns the entry.
fn link_chain(s: &Scratch, name: &str, links: usize, real_file: &Path) -> PathBuf {
    let entry = s.dir(name, 0o755);
    for i in 0..links {
        let at = if i == 0 { "ffmpeg".to_string() } else { format!("hop{i}") };
        if i + 1 == links {
            symlink(real_file, entry.join(&at)).unwrap();
        } else {
            symlink(format!("hop{}", i + 1), entry.join(&at)).unwrap();
        }
    }
    entry
}

#[test]
fn a_link_in_an_open_directory_that_leads_elsewhere_is_skipped_named_and_never_run() {
    // Review round 2, MED-1, shape A with a LINK: `entry/ffmpeg -> open/ffmpeg -> attacker/bin/ffmpeg`. The open directory holds a link, and the file it reaches is in a clean directory, so a check of
    // the entry and of the final file's directory sees nothing; the hop that sits in `open` is the hole.
    let s = Scratch::new("hop-link");
    let marker = s.0.join("ran");
    let attacker = s.dir("attacker", 0o755);
    let planted = s.file(&attacker, "ffmpeg", &trap(&marker), 0o755);
    let open = s.dir("open", 0o777);
    symlink(&planted, open.join("ffmpeg")).unwrap();
    let entry = s.dir("entry", 0o755);
    symlink(open.join("ffmpeg"), entry.join("ffmpeg")).unwrap();
    let safe = s.dir("safe", 0o755);
    let safe_bin = s.file(&safe, "ffmpeg", "#!/bin/sh\necho ffmpeg version 7.0.2 test\n", 0o755);
    let loc = s.locate(None, Some(&path_of(&[&entry])));
    assert_eq!(loc.path, None, "{loc:?}");
    assert_eq!(
        reason(&loc),
        format!("no `ffmpeg` on PATH (skipped a PATH entry whose ffmpeg is in, under or linked into a directory that anyone can write: {} (under {})) (set IRIS_FFMPEG=/absolute/path/to/ffmpeg to name one)", said(&entry, 120), said(&open, 120))
    );
    let found = detect_located(&s.env(), true, &s.locate(None, Some(&path_of(&[&entry, &safe]))), &Bounds::default());
    assert_eq!(found.path.as_deref(), safe_bin.to_str());
    assert!(!marker.exists(), "the planted program was never run");
    // CONTROL: the trap is live
    assert!(std::process::Command::new(&planted).status().unwrap().success() && marker.exists());
}

#[test]
fn a_path_entry_that_is_a_link_through_an_open_directory_is_skipped_named_and_never_run() {
    // Review round 2, MED-1, the entry is a link: `entry2/via -> open/bin -> attacker/bin`. Every directory the entry resolves to is clean; `open` is only passed through.
    let s = Scratch::new("hop-entry");
    let marker = s.0.join("ran");
    s.dir("attacker", 0o755);
    let bin = s.dir("attacker/bin", 0o755);
    s.file(&bin, "ffmpeg", &trap(&marker), 0o755);
    let open = s.dir("open", 0o777);
    symlink(&bin, open.join("bin")).unwrap();
    let entry2 = s.dir("entry2", 0o755);
    let via = entry2.join("via");
    symlink(open.join("bin"), &via).unwrap();
    let loc = s.locate(None, Some(&path_of(&[&via])));
    assert_eq!(loc.path, None, "{loc:?}");
    assert!(reason(&loc).contains(&format!("(under {})", said(&open, 120))), "{}", reason(&loc));
    assert!(!marker.exists(), "never run");
}

#[test]
fn a_relative_link_is_read_in_its_own_directory_and_a_dotdot_that_leaves_an_open_directory_is_judged() {
    let s = Scratch::new("hop-rel");
    let marker = s.0.join("ran");
    // `entry/ffmpeg -> ../open/ffmpeg -> ../attacker/ffmpeg`: both targets are relative to the directory the LINK is in (`entry`, then `open`), not to the PATH entry or the working directory
    let attacker = s.dir("attacker", 0o755);
    s.file(&attacker, "ffmpeg", &trap(&marker), 0o755);
    let open = s.dir("open", 0o777);
    symlink("../attacker/ffmpeg", open.join("ffmpeg")).unwrap();
    let entry = s.dir("entry", 0o755);
    symlink("../open/ffmpeg", entry.join("ffmpeg")).unwrap();
    let loc = s.locate(None, Some(&path_of(&[&entry])));
    assert_eq!(loc.path, None, "{loc:?}");
    assert!(reason(&loc).contains(&format!("(under {})", said(&open, 120))), "{}", reason(&loc));
    // a `..` that LEAVES the open directory: the link target goes down into `open/sub` and back out, and the file it reaches is in a clean directory
    let dotdot = s.dir("dotdot", 0o755);
    symlink("../open/sub/../../attacker/ffmpeg", dotdot.join("ffmpeg")).unwrap();
    s.dir("open/sub", 0o755);
    let loc = s.locate(None, Some(&path_of(&[&dotdot])));
    assert_eq!(loc.path, None, "{loc:?}");
    assert!(reason(&loc).contains(&format!("(under {})", said(&open, 120))), "{}", reason(&loc));
    // a PATH entry spelled with a `..` through an open directory
    let spelled = open.join("../attacker");
    let loc = s.locate(None, Some(&os(&spelled)));
    assert_eq!(loc.path, None, "{loc:?}");
    assert!(reason(&loc).contains(&format!("(under {})", said(&open, 120))), "{}", reason(&loc));
    assert!(!marker.exists(), "never run");
}

#[test]
fn a_loop_a_chain_longer_than_forty_links_and_a_directory_that_cannot_be_read_are_skipped_with_their_reason() {
    let s = Scratch::new("hop-stuck");
    let real_dir = s.dir("real", 0o755);
    let real = s.file(&real_dir, "ffmpeg", "#!/bin/sh\n", 0o755);
    let safe = s.dir("safe", 0o755);
    let safe_bin = s.file(&safe, "ffmpeg", "#!/bin/sh\n", 0o755);
    // a link to itself, and two links to each other
    let selfloop = s.dir("selfloop", 0o755);
    symlink("ffmpeg", selfloop.join("ffmpeg")).unwrap();
    let pair = s.dir("pair", 0o755);
    symlink("b", pair.join("ffmpeg")).unwrap();
    symlink("ffmpeg", pair.join("b")).unwrap();
    for entry in [&selfloop, &pair] {
        let loc = s.locate(None, Some(&path_of(&[entry])));
        assert_eq!(loc.path, None, "{loc:?}");
        assert!(reason(&loc).contains(&format!("(skipped a PATH entry whose ffmpeg could not be followed to a file: {} (more than 40 links followed", said(entry, 120))), "{}", reason(&loc));
        // the search goes on to a safe entry
        assert_eq!(s.locate(None, Some(&path_of(&[entry, &safe]))).path.as_deref(), safe_bin.to_str());
    }
    // the kernel's own bound: 40 links are followed, the 41st is ELOOP. The control is the kernel (`metadata`), so the numbers here are its, not a guess
    let forty = link_chain(&s, "forty", 40, &real);
    let forty_one = link_chain(&s, "forty-one", 41, &real);
    assert!(fs::metadata(forty.join("ffmpeg")).is_ok(), "control: the kernel follows 40");
    assert_eq!(fs::metadata(forty_one.join("ffmpeg")).unwrap_err().raw_os_error(), Some(libc::ELOOP), "control: the kernel refuses 41");
    let ok = s.locate(None, Some(&path_of(&[&forty])));
    assert_eq!(ok.path.as_deref(), real.to_str(), "{ok:?}");
    let loc = s.locate(None, Some(&path_of(&[&forty_one])));
    assert_eq!(loc.path, None, "{loc:?}");
    assert!(reason(&loc).contains("more than 40 links followed"), "{}", reason(&loc));
    // a component that cannot be read: `entry/ffmpeg -> locked/inner/ffmpeg`, `locked` closed to its owner. (Root reads anything: the case needs the user the suite runs as.)
    assert_ne!(unsafe { libc::geteuid() }, 0, "this case needs a user that is not root");
    let locked = s.dir("locked", 0o755);
    let inner = s.dir("locked/inner", 0o755);
    s.file(&inner, "ffmpeg", "#!/bin/sh\n", 0o755);
    let unreadable = s.dir("unreadable", 0o755);
    symlink(inner.join("ffmpeg"), unreadable.join("ffmpeg")).unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let loc = s.locate(None, Some(&path_of(&[&unreadable, &safe])));
    let named = s.locate(None, Some(&path_of(&[&unreadable])));
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(loc.path.as_deref(), safe_bin.to_str(), "{loc:?}");
    // (the sentence bounds the path it names, and this tree's paths are long: the cause is spelled in full)
    assert!(reason(&named).contains("(skipped a PATH entry whose ffmpeg could not be followed to a file: ") && reason(&named).contains(" (PermissionError when it was read))"), "{}", reason(&named));
    // an entry with no `ffmpeg`, and one whose link dangles, are the ordinary "nothing there": passed over without a word
    let empty = s.dir("empty", 0o755);
    let dangling = s.dir("dangling", 0o755);
    symlink(s.0.join("nowhere"), dangling.join("ffmpeg")).unwrap();
    let loc = s.locate(None, Some(&path_of(&[&empty, &dangling])));
    assert_eq!(reason(&loc), "no `ffmpeg` on PATH (set IRIS_FFMPEG=/absolute/path/to/ffmpeg to name one)");
}

#[test]
fn a_clean_chain_of_links_across_clean_directories_is_taken_and_the_final_file_is_what_runs() {
    // `entry/ffmpeg -> ../one/ffmpeg -> /abs/two/ffmpeg -> ../three/ffmpeg(real)`: relative, absolute, relative, all through 0755 directories, and `..` inside one of them
    let s = Scratch::new("hop-clean");
    let three = s.dir("three", 0o755);
    let real = s.file(&three, "ffmpeg", "#!/bin/sh\necho ffmpeg version 7.0.2 test\n", 0o755);
    let two = s.dir("two", 0o755);
    symlink("../three/./sub/../ffmpeg", two.join("ffmpeg")).unwrap();
    s.dir("three/sub", 0o755);
    let one = s.dir("one", 0o755);
    symlink(two.join("ffmpeg"), one.join("ffmpeg")).unwrap();
    let entry = s.dir("entry", 0o755);
    symlink("../one/ffmpeg", entry.join("ffmpeg")).unwrap();
    let loc = s.locate(None, Some(&path_of(&[&entry])));
    assert_eq!((loc.path.as_deref(), loc.reason.as_deref()), (real.to_str(), None), "{loc:?}");
    // the same through an entry that is itself a link, and one spelled with a `..` and a `.`
    let via = s.0.join("via");
    symlink("entry", &via).unwrap();
    assert_eq!(s.locate(None, Some(&path_of(&[&via]))).path.as_deref(), real.to_str());
    let spelled = s.0.join("one/../entry/.");
    assert_eq!(s.locate(None, Some(&os(&spelled))).path.as_deref(), real.to_str());
}


#[test]
fn the_override_is_not_judged_by_the_chain() {
    // `IRIS_FFMPEG` is the operator's explicit choice: a binary in a 0777 directory is used when it is named
    let s = Scratch::new("override-open");
    let open = s.dir("open", 0o777);
    let bin = s.file(&open, "ffmpeg", "#!/bin/sh\n", 0o755);
    let loc = s.locate(Some(&os(&bin)), None);
    assert_eq!((loc.path.as_deref(), loc.source), (bin.to_str(), "env"), "{loc:?}");
    assert_eq!(locate_in(Some(&os(&bin)), None).path.as_deref(), bin.to_str(), "and the unrestricted door says the same");
}

#[test]
fn the_real_walk_reaches_the_root_so_a_sticky_tmp_fails_it() {
    // no ceiling: `/tmp` (1777) is on the way of anything made there
    let dir = std::env::temp_dir().join(format!("iris-ffdetect-real-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(dir.join("ffmpeg"), "#!/bin/sh\n").unwrap();
    fs::set_permissions(dir.join("ffmpeg"), fs::Permissions::from_mode(0o755)).unwrap();
    let loc = locate_in(None, Some(&os(&dir)));
    let _ = fs::remove_dir_all(&dir);
    let tmp = std::env::temp_dir();
    let tmp_mode = fs::metadata(&tmp).unwrap().mode();
    if tmp_mode & 0o002 != 0 {
        assert_eq!(loc.path, None, "{loc:?}");
        assert!(reason(&loc).contains(&format!("(under {})", tmp.canonicalize().unwrap().display())) || reason(&loc).contains("(under /"), "{}", reason(&loc));
    }
    // CONTROL: the same tree under a directory nobody else can write is taken by the real door (the real box's ffmpeg, whose chain this box keeps clean)
    let real = PathBuf::from(std::env::var_os("HOME").expect("HOME")).join(".local/bin");
    let found = locate_in(None, Some(&os(&real)));
    assert!(found.path.is_some(), "the real ffmpeg at {} passes the real walk: {found:?}", real.display());
}

#[test]
fn a_trailing_slash_or_dot_on_the_override_is_the_file_as_the_pythons_realpath_reads_it() {
    let s = Scratch::new("slash");
    let bin = s.dir("bin", 0o755);
    let good = s.file(&bin, "ffmpeg", "#!/bin/sh\n", 0o755);
    for spelled in [format!("{}/", good.display()), format!("{}/.", good.display()), format!("{}//", good.display())] {
        let loc = locate_in(Some(OsStr::new(&spelled)), None);
        assert_eq!(loc.path.as_deref(), good.to_str(), "{spelled}: {loc:?}");
    }
    // a directory with a slash is still not an executable file
    let loc = locate_in(Some(OsStr::new(&format!("{}/", bin.display()))), None);
    assert_eq!(reason(&loc), format!("{} is not an executable file", said(&bin, 200)));
}

// ---------------------------------------------------------------------------
// probing, on a stand-in
// ---------------------------------------------------------------------------

/// A stand-in `ffmpeg` that logs each call to `calls` and answers like one that can do everything.
fn stand_in(calls: &Path, extra: &str) -> String {
    format!(
        r#"#!/bin/sh
echo "$@" >> {calls}
{extra}
case "$*" in
*-version*) echo "ffmpeg version 7.0.2-standin Copyright (c) the people" ;;
*-demuxers*) printf 'File formats:\n D. = Demuxing supported\n .E = Muxing supported\n --\n D  mov,mp4,m4a,3gp,3g2,mj2 QuickTime / MOV\n D  wav WAV\n D  ogg Ogg\n' ;;
*-muxers*) printf 'File formats:\n D. = Demuxing supported\n --\n  E mp4 MP4 (MPEG-4 Part 14)\n' ;;
*-decoders*) printf 'Decoders:\n V..... = Video\n ------\n A....D pcm_s16le PCM signed 16-bit little-endian\n A....D flac FLAC\n' ;;
*-encoders*) printf 'Encoders:\n ------\n A....D aac AAC (Advanced Audio Coding)\n' ;;
*-filters*) printf 'Filters:\n T.. = Timeline support\n ... loudnorm      A->A       EBU R128 loudness normalization\n TSC volume        A->A       Change input volume.\n' ;;
esac
"#,
        calls = calls.display()
    )
}

fn quick() -> Bounds {
    Bounds { probe_timeout_s: 20.0, ..Bounds::default() }
}

/// The probes share one process-wide cache; a test that reads or fills it takes this first.
static CACHE_GUARD: Mutex<()> = Mutex::new(());

fn located(path: &Path) -> Located {
    locate_in(Some(&os(path)), None)
}

#[test]
fn a_stand_in_that_can_do_everything_is_decided_by_what_its_lists_say() {
    let _g = CACHE_GUARD.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let s = Scratch::new("probe-ok");
    let calls = s.0.join("calls");
    let bin = s.file(&s.dir("bin", 0o755), "ffmpeg", &stand_in(&calls, ""), 0o755);
    let found = probe(&located(&bin), &s.dir("tmp", 0o700), &quick());
    assert!(found.available, "{found:?}");
    assert_eq!((found.state, found.version.as_deref(), found.version_line.as_deref()), ("ok", Some("7.0.2-standin"), Some("ffmpeg version 7.0.2-standin Copyright (c) the people")));
    assert!(found.capabilities.remux && found.capabilities.loudnorm && found.capabilities.aac, "{found:?}");
    assert_eq!(found.reason, None);
    assert!(found.missing.is_empty());
    assert_eq!(found.demuxers.iter().map(String::as_str).collect::<Vec<_>>(), ["mov", "mp4", "m4a", "3gp", "3g2", "mj2", "ogg", "wav"].iter().copied().collect::<std::collections::BTreeSet<_>>().into_iter().collect::<Vec<_>>());
    let log = fs::read_to_string(&calls).unwrap();
    assert_eq!(log.lines().collect::<Vec<_>>(), ["-nostdin -hide_banner -version", "-nostdin -hide_banner -demuxers", "-nostdin -hide_banner -muxers", "-nostdin -hide_banner -decoders", "-nostdin -hide_banner -encoders", "-nostdin -hide_banner -filters"]);
    assert_eq!(fs::read_dir(s.0.join("tmp")).unwrap().count(), 0, "the probe's private directory is gone");
}

#[test]
fn a_build_that_lacks_a_muxer_is_incapable_of_what_needs_it_and_says_what() {
    let _g = CACHE_GUARD.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let s = Scratch::new("probe-incapable");
    let calls = s.0.join("calls");
    let body = stand_in(&calls, "").replace("  E mp4 MP4 (MPEG-4 Part 14)", "  E matroska Matroska");
    let bin = s.file(&s.dir("bin", 0o755), "ffmpeg", &body, 0o755);
    let found = probe(&located(&bin), &s.dir("tmp", 0o700), &quick());
    assert!(found.available);
    assert!(!found.capabilities.any(), "{found:?}");
    assert_eq!(found.missing_of(Use::Remux), ["muxer mp4"]);
    assert_eq!(found.missing_of(Use::Aac), ["muxer mp4"]);
    assert_eq!(found.missing_of(Use::Loudnorm), ["muxer mp4"]);
    assert_eq!(found.reason.as_deref(), Some("this ffmpeg lacks what every use needs (remux: muxer mp4, loudnorm: muxer mp4, aac: muxer mp4)"));
}

#[test]
fn a_binary_that_will_not_run_or_is_not_ffmpeg_is_said_so_and_never_available() {
    let _g = CACHE_GUARD.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let s = Scratch::new("probe-bad");
    let bin = s.dir("bin", 0o755);
    let tmp = s.dir("tmp", 0o700);
    let cases: [(&str, &str, &str, &str); 3] = [
        ("fails", "#!/bin/sh\necho 'boom: no codecs' >&2\nexit 7\n", "will-not-run", "exited 7: boom: no codecs"),
        ("impostor", "#!/bin/sh\necho 'Chromium 1.2.3'\n", "unidentified", "ran but did not identify itself as ffmpeg (-version printed 'Chromium 1.2.3')"),
        ("notaprogram", "echo hi\n", "will-not-run", "did not answer -version (spawn-failed)"),
    ];
    for (name, body, state, says) in cases {
        let path = s.file(&bin, name, body, 0o755);
        let found = probe(&located(&path), &tmp, &quick());
        assert!(!found.available, "{name}: {found:?}");
        assert_eq!(found.state, state, "{name}");
        assert!(found.reason.as_deref().unwrap().contains(says), "{name}: {:?}", found.reason);
        assert!(!found.capabilities.any() && found.version.is_none());
    }
    let slow = s.file(&bin, "slow", "#!/bin/sh\nsleep 600\n", 0o755);
    let tight = Bounds { probe_timeout_s: 0.3, ..Bounds::default() };
    let started = std::time::Instant::now();
    let found = probe(&located(&slow), &tmp, &tight);
    assert_eq!(found.state, "will-not-run");
    assert!(found.reason.as_deref().unwrap().ends_with("did not answer -version (timeout)"), "{:?}", found.reason);
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
    assert_eq!(fs::read_dir(&tmp).unwrap().count(), 0, "every probe's private directory is removed, a timed-out one included");
}

#[test]
fn a_list_that_times_out_or_cannot_be_read_leaves_that_capability_unread_and_says_why() {
    let _g = CACHE_GUARD.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let s = Scratch::new("probe-lists");
    let calls = s.0.join("calls");
    let extra = r#"case "$*" in *-muxers*) sleep 600 ;; *-filters*) echo 'not a listing'; exit 0 ;; esac"#;
    let bin = s.file(&s.dir("bin", 0o755), "ffmpeg", &stand_in(&calls, extra), 0o755);
    let found = probe(&located(&bin), &s.dir("tmp", 0o700), &Bounds { probe_timeout_s: 1.5, ..Bounds::default() });
    assert!(found.available);
    assert_eq!(found.missing_of(Use::Remux), ["muxer list unreadable"]);
    assert_eq!(found.missing_of(Use::Loudnorm), ["muxer list unreadable", "filter list unreadable"]);
    assert!(!found.capabilities.any());
    assert_eq!(found.reason.as_deref(), Some("-muxers did not answer within 1.5s; -filters printed a listing iris could not read"));
}

#[test]
fn a_detection_is_cached_on_the_files_identity_and_a_refresh_runs_it_again() {
    let _g = CACHE_GUARD.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let s = Scratch::new("cache");
    let env = s.env();
    let calls = s.0.join("calls");
    let bin = s.file(&s.dir("bin", 0o755), "ffmpeg", &stand_in(&calls, ""), 0o755);
    let loc = located(&bin);
    reset();
    let count = || fs::read_to_string(&calls).map_or(0, |t| t.lines().count());
    let first = detect_located(&env, false, &loc, &Bounds::default());
    assert!(first.available);
    assert_eq!(count(), 6);
    assert_eq!(detect_located(&env, false, &loc, &Bounds::default()), first);
    assert_eq!(count(), 6, "the second answer came from the cache");
    detect_located(&env, true, &loc, &Bounds::default());
    assert_eq!(count(), 12, "a refresh asks the binary again");
    // a different file under the same name is a different key
    fs::write(&bin, format!("{}\n# changed\n", stand_in(&calls, ""))).unwrap();
    let changed = detect_located(&env, false, &located(&bin), &Bounds::default());
    assert!(changed.available);
    assert_eq!(count(), 18, "the file's identity moved, so the cache did not answer");
    reset();
}

#[test]
fn nothing_is_run_when_there_is_no_binary_or_the_test_clock_is_armed() {
    let _g = CACHE_GUARD.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let s = Scratch::new("clock");
    let calls = s.0.join("calls");
    let bin = s.file(&s.dir("bin", 0o755), "ffmpeg", &stand_in(&calls, ""), 0o755);
    let absent = detect_located(&s.env(), true, &locate_in(None, None), &Bounds::default());
    assert_eq!((absent.available, absent.state), (false, "absent"));
    assert_eq!(absent.reason.as_deref(), Some("no `ffmpeg` on PATH (set IRIS_FFMPEG=/absolute/path/to/ffmpeg to name one)"));
    // an armed clock: every state location inside one private directory D, and a clock value
    let d = s.dir("private", 0o700);
    let at = |name: &str| d.join(name).to_string_lossy().into_owned();
    fs::create_dir_all(d.join("home")).unwrap();
    fs::create_dir_all(d.join("tmp")).unwrap();
    let env: HashMap<String, String> = [
        ("IRIS_TEST_CLOCK", "1700000000".to_string()),
        ("IRIS_SESSIONS", at("sessions.json")),
        ("IRIS_STATE", at("state.json")),
        ("HOME", at("home")),
        ("TMPDIR", at("tmp")),
        ("XDG_CONFIG_HOME", at("config")),
        ("XDG_STATE_HOME", at("state")),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    assert!(iris_state::testclock::arm(&env).is_some(), "the fixture really arms the clock");
    reset();
    let armed = detect_located(&env, true, &located(&bin), &Bounds::default());
    assert_eq!((armed.available, armed.state), (false, "unprobed"), "{armed:?}");
    assert!(armed.reason.as_deref().unwrap().starts_with("refused:test-clock"), "{:?}", armed.reason);
    assert_eq!(armed.path.as_deref(), bin.to_str(), "it still says WHERE the binary is");
    assert!(!calls.exists(), "nothing was run");
    // and it was not cached: the next, unarmed, detection runs the binary
    assert!(detect_located(&s.env(), false, &located(&bin), &Bounds::default()).available);
    assert!(calls.exists());
    reset();
}
