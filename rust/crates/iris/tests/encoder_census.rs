//! The census of invariant I-9 (SPEC I-9, D-5; the row that adds the first media crate owes it, P8-47): **no encoder or muxer crate is anywhere in the tree.**
//! Chrome encodes and muxes (`MediaRecorder`, `VideoEncoder`), a vendored gifenc runs in a scratch Chrome, and an `ffmpeg` on PATH is a child process, so no crate
//! that encodes or muxes video, audio or an image, and no binding to a codec library, may be a package of `rust/Cargo.lock`.
//!
//! TWO HALVES, because `rust/deny.toml`'s ban list is by exact crate name and says itself that it is "NOT exhaustive (a crate under a name nobody listed gets through)":
//! 1. every package of `rust/Cargo.lock` (the whole resolved tree, on every target, dev and build dependencies included) is looked up in the ban list `deny.toml` carries;
//! 2. every package name is matched against the name patterns below (the substrings and the whole name tokens an encoder, a muxer or a codec binding goes by).
//! A hit FAILS THE TEST WITH THE PACKAGE'S NAME. The way past a hit is a reviewed edit of [`REVIEWED`] (the package, and a reason that is not "the crate is convenient"), which this file
//! then holds to be real: a reason is never empty and a reviewed package that is no longer in the lock is itself a failure, so an exception cannot outlive its need.
//!
//! The patterns are a net and not a proof: a crate named `quux` that encodes AAC gets through both halves, and the other half of the rule is a reviewer reading `cargo tree` on every
//! lockfile change (the same caveat `deny.toml` states). What the test does prove is the part a machine can: today's lock is clean, a list entry or a pattern hit fails by name, and the
//! parsers behind it read the real files (a lockfile or a ban list that parsed to nothing is not a pass).
//!
//! Nothing is compiled or fetched: the two files are read as text, so a registry that is not in the cache cannot make this test pass or fail.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Packages that match a pattern or the ban list and are admitted anyway: `(package name, the reason)`. EMPTY on purpose. Admitting one is a reviewed edit with its reason written here
/// and, for a crate on the ban list, in `deny.toml` too.
const REVIEWED: &[(&str, &str)] = &[];

/// A package name that CONTAINS one of these is a hit. Long or distinctive strings only, where a false positive is rare enough that a hit deserves a human.
const SUBSTRINGS: &[&str] = &[
    "ffmpeg", "mpeg", "gstreamer", "libav", "openh264", "h264", "h265", "x264", "x265", "hevc", "vpx", "libaom", "dav1d", "rav1e", "ravif", "av1", "avif", "heif", "theora", "vorbis", "opus", "speex", "flac", "mp3", "mp4",
    "m4a", "webm", "matroska", "mkv", "gifski", "giflib", "libgif", "jpeg", "libpng", "lodepng", "png", "libwebp", "tiff", "mp3lame", "fdk", "libwebm", "minimp4", "muxide", "mux",
];

/// A package name one of whose WORDS (the name split on every non-alphanumeric character) is one of these is a hit. Short or ordinary words, where a substring would hit crates that have
/// nothing to do with media (`image` would hit `imagesize`, `wav` a hundred names, `aom` and `gif` short runs of letters inside longer words).
const TOKENS: &[&str] = &["gif", "image", "hound", "lame", "webp", "aac", "wav", "wave", "ogg", "aom", "avi", "video", "audio", "codec", "encoder", "muxer", "encode"];

/// `[(name, version)]` of every `[[package]]` of a `Cargo.lock` text, in file order. A package with no `name` line is not skipped but fails the parse, and the count is checked against the
/// number of `[[package]]` headers so a changed lockfile layout cannot make a package vanish from the census.
fn packages_of_lock(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut headers = 0usize;
    let mut name: Option<String> = None;
    let mut version = String::new();
    let mut in_package = false;
    fn flush(name: &mut Option<String>, version: &mut String, out: &mut Vec<(String, String)>, in_package: bool) -> Result<(), String> {
        if in_package {
            match name.take() {
                Some(n) => out.push((n, std::mem::take(version))),
                None => return Err("a [[package]] of the lockfile has no name line".to_string()),
            }
        }
        Ok(())
    }
    for line in text.lines() {
        if line.starts_with("[[package]]") {
            flush(&mut name, &mut version, &mut out, in_package)?;
            in_package = true;
            headers += 1;
        } else if line.starts_with('[') {
            flush(&mut name, &mut version, &mut out, in_package)?;
            in_package = false;
        } else if in_package {
            if let Some(v) = quoted_value(line, "name") {
                name = Some(v);
            } else if let Some(v) = quoted_value(line, "version") {
                version = v;
            }
        }
    }
    flush(&mut name, &mut version, &mut out, in_package)?;
    if out.len() != headers {
        return Err(format!("{headers} [[package]] headers and {} names read", out.len()));
    }
    Ok(out)
}

/// `key = "value"` at the start of a line.
fn quoted_value(line: &str, key: &str) -> Option<String> {
    let rest = line.strip_prefix(key)?.trim_start().strip_prefix('=')?.trim();
    let inner = rest.strip_prefix('"')?;
    Some(inner[..inner.find('"')?].to_string())
}

/// The `crate = "name"` of every entry of `[bans] deny = [ ... ]` in a `deny.toml` text.
fn banned_of_deny(text: &str) -> Result<BTreeSet<String>, String> {
    let mut banned = BTreeSet::new();
    let (mut in_bans, mut in_deny) = (false, false);
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('[') && !in_deny {
            in_bans = t == "[bans]";
            continue;
        }
        if !in_bans {
            continue;
        }
        if !in_deny {
            in_deny = t.starts_with("deny") && t.contains('=') && t.contains('[');
            continue;
        }
        if t.starts_with(']') {
            in_deny = false;
            continue;
        }
        if t.starts_with('#') {
            continue;
        }
        if let Some(at) = t.find("crate") {
            let name = quoted_value(&t[at..], "crate").ok_or_else(|| format!("a ban entry the census cannot read: {t}"))?;
            banned.insert(name);
        }
    }
    if banned.is_empty() {
        return Err("no [bans] deny entries were read from deny.toml".to_string());
    }
    Ok(banned)
}

/// Why `name` is a hit, or `None`. The ban list is looked at first (the exact names the gate's `cargo deny check bans` also refuses), then the patterns.
fn hit(name: &str, banned: &BTreeSet<String>) -> Option<String> {
    let lower = name.to_ascii_lowercase();
    if banned.contains(name) || banned.contains(&lower) {
        return Some("it is on the ban list of rust/deny.toml".to_string());
    }
    if let Some(s) = SUBSTRINGS.iter().find(|s| lower.contains(*s)) {
        return Some(format!("its name contains `{s}`, the mark of an encoder, a muxer or a codec binding"));
    }
    let words: Vec<&str> = lower.split(|c: char| !c.is_ascii_alphanumeric()).filter(|w| !w.is_empty()).collect();
    if let Some(w) = TOKENS.iter().find(|t| words.contains(*t)) {
        return Some(format!("its name has the word `{w}`, the mark of an encoder, a muxer or a codec binding"));
    }
    None
}

/// Every package of `lock` that is a hit and is not [`REVIEWED`], as `name version: why`.
fn offenders(lock: &[(String, String)], banned: &BTreeSet<String>, reviewed: &[(&str, &str)]) -> Vec<String> {
    lock.iter()
        .filter(|(n, _)| !reviewed.iter().any(|(r, _)| r == n))
        .filter_map(|(n, v)| hit(n, banned).map(|why| format!("{n} {v}: {why}")))
        .collect()
}

fn rust_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
}

fn read(rel: &str) -> String {
    let p = rust_root().join(rel);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e} (a census over a file it cannot read is never a pass)", p.display()))
}

fn live() -> (Vec<(String, String)>, BTreeSet<String>) {
    let lock = packages_of_lock(&read("Cargo.lock")).expect("rust/Cargo.lock parses");
    let banned = banned_of_deny(&read("deny.toml")).expect("rust/deny.toml's ban list parses");
    (lock, banned)
}

#[test]
fn no_package_of_the_lockfile_is_an_encoder_or_a_muxer_or_a_codec_binding() {
    let (lock, banned) = live();
    let bad = offenders(&lock, &banned, REVIEWED);
    assert!(bad.is_empty(), "I-9: iris authors no encoder or muxer, and the lockfile names one ({} packages judged): {bad:#?}", lock.len());
}

#[test]
fn the_census_reads_the_real_files_so_a_clean_answer_is_not_vacuous() {
    let (lock, banned) = live();
    let names: BTreeSet<&str> = lock.iter().map(|(n, _)| n.as_str()).collect();
    // the workspace's own crates, the media crate among them, are packages of the lock: the walk is over the tree it claims to be over
    for must in ["iris", "iris-media", "iris-ritual", "iris-cdp", "iris-proc", "libc", "ring"] {
        assert!(names.contains(must), "{must} is not a package of rust/Cargo.lock ({} read): the census is looking at the wrong file", lock.len());
    }
    assert!(lock.len() >= 40, "{} packages read", lock.len());
    let headers = read("Cargo.lock").lines().filter(|l| l.starts_with("[[package]]")).count();
    assert_eq!(lock.len(), headers, "every [[package]] of the lock is a name the census read");
    // the ban list read is the one I-9 names: the encoders and muxers the common crates are, and the reasons are not read as names
    for must in ["ffmpeg", "ffmpeg-next", "gstreamer", "openh264", "x264", "rav1e", "mp4", "webm", "gif", "image", "png", "hound", "opus", "lame"] {
        assert!(banned.contains(must), "{must} is not read from deny.toml's ban list ({} read): the first half of the census would pass a crate that cargo deny refuses", banned.len());
    }
    assert!(banned.len() >= 50, "{} ban entries read", banned.len());
    // the workspace's own crates are not hits (the media crate is named `iris-media`, and only a crate that encodes is a hit)
    for own in names.iter().filter(|n| **n == "iris" || n.starts_with("iris-")) {
        assert!(hit(own, &banned).is_none(), "{own}: {:?}", hit(own, &banned));
    }
}

#[test]
fn every_entry_of_the_ban_list_is_a_hit_by_its_name_alone() {
    let (_, banned) = live();
    assert!(!banned.is_empty());
    // the first half: a lock that names any listed crate fails with that crate's name, whatever its version
    for name in &banned {
        let lock = vec![(name.clone(), "9.9.9".to_string())];
        let bad = offenders(&lock, &banned, &[]);
        assert_eq!(bad.len(), 1, "{name}");
        assert!(bad[0].starts_with(&format!("{name} 9.9.9: ")), "{}", bad[0]);
        assert!(bad[0].contains("ban list"), "{}", bad[0]);
    }
}

#[test]
fn a_crate_nobody_listed_is_caught_by_its_name_and_the_report_names_it() {
    let (_, banned) = live();
    // none of these is on the ban list: the pattern half is what stops them
    for name in [
        "openh264-sys3", "x264-rs", "rav1e-sys", "libvpx-sys2", "mp4-writer", "mp4parse-muxer", "gifski-lib", "gif-dispose", "image-webp", "png-encode", "lodepng", "jpeg-encoder-rs", "mp3lame-sys", "libopus-sys",
        "flac-sys", "vorbis-encoder", "ogg", "hound-rs", "wav", "aac-enc", "fdk-aac-sys", "av1-encoder", "ffmpeg-sidecar", "gstreamer-rtsp", "webm-muxer", "matroska-rs", "libwebp-next", "tiff-writer", "video-encoder", "audio-codec",
        "My-MP4-Thing",
    ] {
        assert!(!banned.contains(name), "{name} is on the ban list, so this fixture is not testing the patterns");
        let lock = vec![("serde".to_string(), "1.0.0".to_string()), (name.to_string(), "0.1.0".to_string())];
        let bad = offenders(&lock, &banned, &[]);
        assert_eq!(bad.len(), 1, "{name} was not caught by a pattern: {bad:?}");
        assert!(bad[0].starts_with(&format!("{name} 0.1.0: ")), "the report must name the package: {}", bad[0]);
    }
    // and a lockfile text carrying one fails the way the live test would, by name
    let text = "version = 4\n\n[[package]]\nname = \"libc\"\nversion = \"0.2.1\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"gifski-lib\"\nversion = \"1.2.3\"\n";
    let bad = offenders(&packages_of_lock(text).unwrap(), &banned, &[]);
    assert_eq!(bad.len(), 1);
    assert!(bad[0].starts_with("gifski-lib 1.2.3: "), "{bad:?}");
}

#[test]
fn ordinary_crates_are_not_hits_so_the_patterns_do_not_cry_wolf() {
    let (lock, banned) = live();
    // what the tree is made of today, and names the patterns sit close to without being an encoder
    for name in [
        "ring", "rustls", "rustls-webpki", "libc", "cc", "shlex", "zeroize", "subtle", "untrusted", "wasi", "adler2", "miniz_oxide", "windows-sys", "windows_x86_64_msvc", "bitflags", "once_cell", "cfg-if", "getrandom", "security-framework",
        "imagesize", "serde", "serde_json", "tokio", "memchr", "sha2", "base64", "regex", "unicode-width", "iris-media", "iris-state", "iris-proc",
    ] {
        assert!(hit(name, &banned).is_none(), "{name}: {:?}", hit(name, &banned));
    }
    assert!(offenders(&lock, &banned, &[]).is_empty());
}

#[test]
fn a_reviewed_exception_is_a_real_package_with_a_reason_and_is_the_only_way_past_a_hit() {
    let (lock, banned) = live();
    for (name, reason) in REVIEWED {
        assert!(!reason.trim().is_empty(), "{name}: a reviewed exception without a reason");
        assert!(lock.iter().any(|(n, _)| n == name), "{name} is reviewed but is not a package of the lock: delete the exception");
    }
    // the mechanism, on a planted hit: unreviewed it fails by name, reviewed it passes, and the exception covers exactly that name
    let planted = vec![("gif".to_string(), "0.13.1".to_string()), ("mp4e".to_string(), "0.1.0".to_string())];
    assert_eq!(offenders(&planted, &banned, &[]).len(), 2);
    let after = offenders(&planted, &banned, &[("gif", "decode only, reviewed 2026-12-11 (a fixture, never shipped)")]);
    assert_eq!(after.len(), 1);
    assert!(after[0].starts_with("mp4e 0.1.0: "), "{after:?}");
}

#[test]
fn the_parsers_refuse_what_they_cannot_read_instead_of_reading_nothing() {
    // a lock package with no name line, and a lock whose headers outnumber its names
    assert!(packages_of_lock("[[package]]\nversion = \"1\"\n").is_err());
    assert_eq!(packages_of_lock("version = 3\n").unwrap(), vec![]);
    // a ban list with no entries is an error, a comment that mentions a crate is not an entry, and a table named like a ban list elsewhere is not read
    assert!(banned_of_deny("[bans]\ndeny = [\n]\n").is_err());
    assert!(banned_of_deny("[licenses]\nallow = [\"MIT\"]\n").is_err());
    let text = "[sources]\ndeny = [\n { crate = \"not-here\" },\n]\n[bans]\nmultiple-versions = \"warn\"\n# { crate = \"commented\" }\ndeny = [\n    { crate = \"a-codec\", reason = \"I-9: x\" },\n    { crate = \"b\", reason = \"crate = \\\"c\\\"\" },\n]\n[advisories]\nignore = []\n";
    let banned = banned_of_deny(text).unwrap();
    assert_eq!(banned.iter().map(String::as_str).collect::<Vec<_>>(), vec!["a-codec", "b"]);
}
