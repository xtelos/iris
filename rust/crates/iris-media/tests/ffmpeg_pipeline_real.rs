//! P8-48 stage 2: the pipeline against the REAL `ffmpeg`, when the box has a capable one (`iris_media::ffmpeg::detect::locate`: `IRIS_FFMPEG`, else the PATH search; the binary that ran is printed).
//!
//! * a fragmented mp4 whose `mvhd` duration is 0 (the shape of a `--chunked` take) comes out with a real one, the samples copied, the sidecar naming the tool by its basename, its version and both hashes;
//! * a crafted mp4 whose `dref` is a Mac alias naming another file cannot make ffmpeg read it: the CONTROL (the same file through ffmpeg with `-enable_drefs 1 -use_absolute_path 1`) DOES carry the
//!   target's bytes into its output, so the file is live and the negative through the adapter is not a vacuous one (the frozen `TestAHostileInputCannotMakeFfmpegReadAnotherFile`, ported).
//!
//! No capable ffmpeg is a skipped case here, as the Python's `needs_real` decorator skips it; set `IRIS_REQUIRE_REAL_FFMPEG=1` and its absence is a failure instead (a gate on a box that must have one).
//! ffmpeg is a test-only tool in this file: it makes the fragmented film and the control, and no verdict reads what it made.

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use iris_media::ffmpeg::detect::{detect_located, locate, Detected};
use iris_media::ffmpeg::pipeline::{pipeline, Request};
use iris_media::ffmpeg::{Bounds, Use};
use iris_state::outpath::Door;
use iris_verdict::Value;

struct World {
    root: PathBuf,
    tmp: PathBuf,
    art: PathBuf,
    env: HashMap<String, String>,
    found: Detected,
}

fn world(tag: &str) -> Option<World> {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let root = std::env::temp_dir().join(format!("iris-ffreal-{tag}-{}-{}", std::process::id(), NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let root = root.canonicalize().unwrap();
    let (tmp, art) = (root.join("tmp"), root.join("art"));
    for d in [&tmp, &art, &root.join("w")] {
        fs::create_dir_all(d).unwrap();
        fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let env = HashMap::from([
        ("TMPDIR".to_string(), tmp.to_string_lossy().into_owned()),
        ("IRIS_ARTIFACT_ROOT".to_string(), art.to_string_lossy().into_owned()),
        ("HOME".to_string(), root.to_string_lossy().into_owned()),
    ]);
    let found = detect_located(&env, true, &locate(), &Bounds::default());
    if !(found.available && found.capabilities.get(Use::Remux)) {
        let _ = fs::remove_dir_all(&root);
        assert!(std::env::var_os("IRIS_REQUIRE_REAL_FFMPEG").is_none(), "IRIS_REQUIRE_REAL_FFMPEG is set and this box has no capable ffmpeg: {:?}", found.reason);
        eprintln!("skipped: no capable ffmpeg on this box ({:?})", found.reason);
        return None;
    }
    eprintln!("real ffmpeg: {} ({})", found.path.as_deref().unwrap_or("?"), found.version_line.as_deref().unwrap_or("?"));
    Some(World { root, tmp, art, env, found })
}

impl World {
    fn w(&self, name: &str) -> PathBuf {
        self.root.join("w").join(name)
    }

    fn remux(&self, source: &Path, out: &Path) -> Value {
        let door = Door::new(&self.env);
        let req = Request { source: &source.to_string_lossy(), out: &out.to_string_lossy(), outside_root: false, timeout_s: None };
        pipeline(Use::Remux, &self.env, &door, &req, &Bounds::default(), &self.found)
    }

    fn leftovers(&self) -> Vec<String> {
        fs::read_dir(&self.tmp).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect()
    }

    /// The real ffmpeg as a test-only tool: `args`, bounded to a minute.
    fn tool(&self, args: &[&str]) -> std::process::Output {
        let mut cmd = Command::new(self.found.path.as_deref().unwrap());
        cmd.args(["-hide_banner", "-loglevel", "error"]).args(args).env_clear().env("PATH", "/usr/bin:/bin");
        cmd.output().expect("ffmpeg started")
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn text(v: &Value, key: &str) -> String {
    match v.get(key) {
        Some(Value::Str(s)) => s.clone(),
        other => format!("<{other:?}>"),
    }
}

fn sha256(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes).as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// A fragmented mp4 whose `mvhd` duration is 0, made by the real ffmpeg as a PROBE TOOL (iris authors no muxer).
fn fragmented(w: &World, name: &str) -> PathBuf {
    let path = w.w(name);
    let made = w.tool(&[
        "-f", "lavfi", "-i", "testsrc=size=160x120:rate=10", "-t", "2", "-c:v", "libx264", "-pix_fmt", "yuv420p", "-movflags", "empty_moov+frag_keyframe+default_base_moof", "-y",
        &path.to_string_lossy(),
    ]);
    assert!(made.status.success(), "the real ffmpeg made no fragmented film (no libx264 on this build?): {}", String::from_utf8_lossy(&made.stderr));
    path
}

fn duration_of(path: &Path) -> Option<f64> {
    let film = iris_ritual::mp4::read(&path.to_string_lossy());
    assert!(film.ok, "{path:?}: {:?}", film.error);
    film.movie_duration_s
}

#[test]
fn a_zero_mvhd_duration_becomes_a_real_one_and_the_sidecar_names_the_tool_and_both_hashes() {
    let Some(w) = world("zero") else { return };
    let src = fragmented(&w, "chunked.mp4");
    assert_eq!(duration_of(&src), Some(0.0), "the input is the defect this use exists to fix");
    let out = w.art.join("progressive.mp4");
    let res = w.remux(&src, &out);
    assert_eq!(text(&res, "state"), "remuxed", "{res:?}");
    let got = duration_of(&out).expect("a duration");
    assert!(got > 1.5, "the remuxed film carries a real duration: {got}");
    assert_eq!(w.leftovers(), Vec::<String>::new(), "no private directory is left");
    let (src_bytes, out_bytes) = (fs::read(&src).unwrap(), fs::read(&out).unwrap());
    let doc = iris_script::pyjson::loads_text(&fs::read(w.art.join("progressive.mp4.json")).unwrap()).unwrap();
    let post = match doc.get("post") {
        Some(Value::List(l)) if l.len() == 1 => l[0].clone(),
        other => panic!("{other:?}"),
    };
    assert_eq!(text(&post, "tool"), "ffmpeg");
    assert_eq!(text(&post, "use"), "remux");
    assert_eq!(text(&post, "version"), self_version(&w));
    assert_eq!(text(&post, "input_sha256"), sha256(&src_bytes));
    assert_eq!(text(&post, "output_sha256"), sha256(&out_bytes));
    let path = w.found.path.clone().unwrap();
    let (dir, base) = path.rsplit_once('/').unwrap();
    assert_eq!(text(&post, "binary"), base, "the basename, never where it lives");
    assert!(!String::from_utf8_lossy(&fs::read(w.art.join("progressive.mp4.json")).unwrap()).contains(&format!("{dir}/")), "no directory of the binary reaches the sidecar");
    assert_eq!(doc.get("evidence"), Some(&Value::Bool(false)));
    assert_eq!(text(doc.get("derived_from").unwrap(), "sha256"), sha256(&src_bytes));
    // the samples were copied: the codec of the input is the codec of the output
    let probe = |p: &Path| {
        let mut cmd = Command::new(w.found.path.as_deref().unwrap());
        cmd.args(["-hide_banner", "-i", &p.to_string_lossy()]).env_clear().env("PATH", "/usr/bin:/bin");
        String::from_utf8_lossy(&cmd.output().unwrap().stderr).into_owned()
    };
    assert!(probe(&src).contains("h264") && probe(&out).contains("h264"), "no video is re-encoded: both are h264");
}

fn self_version(w: &World) -> String {
    w.found.version.clone().unwrap()
}

// ---------------------------------------------------------------------------------------------------------------------
// the hostile `dref`
// ---------------------------------------------------------------------------------------------------------------------

fn bx(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut out = ((8 + payload.len()) as u32).to_be_bytes().to_vec();
    out.extend_from_slice(kind);
    out.extend_from_slice(payload);
    out
}

fn full(kind: &[u8; 4], payload: &[u8], flags: u32) -> Vec<u8> {
    let mut body = flags.to_be_bytes().to_vec();
    body.extend_from_slice(payload);
    bx(kind, &body)
}

fn be32(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_be_bytes()).collect()
}

/// A Mac alias `dref` entry, the one external-reference form ffmpeg's mov demuxer parses (`url ` entries are ignored, measured): the fixed 150-byte record, then the tags: an absolute path
/// (type 2) with `:` as the separator, and the end marker.
fn alias_record(path_in_alias: &str, nlvl_from: u16, nlvl_to: u16) -> Vec<u8> {
    let raw = path_in_alias.as_bytes();
    let leaf_name = path_in_alias.replace(':', "/");
    let mut leaf = leaf_name.rsplit('/').next().unwrap_or("").as_bytes().to_vec();
    leaf.truncate(63);
    let mut tag = 2u16.to_be_bytes().to_vec();
    tag.extend_from_slice(&((raw.len() + (raw.len() & 1)) as u16).to_be_bytes());
    tag.extend_from_slice(raw);
    tag.extend(std::iter::repeat_n(0u8, raw.len() & 1));
    let mut body = vec![0u8; 10 + 1 + 27 + 12];
    body.push(leaf.len() as u8);
    let mut padded = leaf.clone();
    padded.resize(63, 0);
    body.extend(padded);
    body.extend([0u8; 16]);
    body.extend(nlvl_from.to_be_bytes());
    body.extend(nlvl_to.to_be_bytes());
    body.extend([0u8; 16]);
    body.extend(tag);
    body.extend((-1i16).to_be_bytes());
    body.extend(0u16.to_be_bytes());
    let mut rec = 0u32.to_be_bytes().to_vec();
    rec.extend(body);
    bx(b"alis", &rec)
}

/// A one-sample AAC mp4 whose only sample lives in an EXTERNAL file named by its `dref`.
fn mp4_with_dref(alias_path: &str, sample_bytes: u32, nlvl_from: u16, nlvl_to: u16) -> Vec<u8> {
    let matrix = be32(&[0x10000, 0, 0, 0, 0x10000, 0, 0, 0, 0x4000_0000]);
    let mut mvhd = be32(&[0, 0, 1000, 1000]);
    mvhd.extend(be32(&[0x0001_0000]));
    mvhd.extend(0x0100u16.to_be_bytes());
    mvhd.extend([0u8; 10]);
    mvhd.extend(&matrix);
    mvhd.extend([0u8; 24]);
    mvhd.extend(be32(&[2]));
    let mut tkhd = be32(&[0, 0, 1, 0, 1000]);
    tkhd.extend([0u8; 8]);
    for v in [0i16, 0, 0x0100] {
        tkhd.extend(v.to_be_bytes());
    }
    tkhd.extend(0u16.to_be_bytes());
    tkhd.extend(&matrix);
    tkhd.extend(be32(&[0, 0]));
    let mut mdhd = be32(&[0, 0, 8000, 8000]);
    mdhd.extend(0x55c4u16.to_be_bytes());
    mdhd.extend(0u16.to_be_bytes());
    let mut hdlr = vec![0u8; 4];
    hdlr.extend(b"soun");
    hdlr.extend([0u8; 12]);
    hdlr.push(0);
    let mut dref_payload = be32(&[1]);
    dref_payload.extend(alias_record(alias_path, nlvl_from, nlvl_to));
    let dref = full(b"dref", &dref_payload, 0);
    let asc = [5u8, 2, 0x15, 0x88];
    let mut dcd = vec![4u8, 13 + asc.len() as u8, 0x40, 0x15, 0, 0, 0];
    dcd.extend(be32(&[0, 0]));
    dcd.extend(asc);
    let mut esd = vec![3u8, (3 + dcd.len() + 3) as u8];
    esd.extend(1u16.to_be_bytes());
    esd.push(0);
    esd.extend(&dcd);
    esd.extend([6u8, 1, 2]);
    let mut entry = vec![0u8; 6];
    entry.extend(1u16.to_be_bytes());
    entry.extend([0u8; 8]);
    for v in [1u16, 16, 0, 0] {
        entry.extend(v.to_be_bytes());
    }
    entry.extend((8000u32 << 16).to_be_bytes());
    entry.extend(full(b"esds", &esd, 0));
    let mut stsd = be32(&[1]);
    stsd.extend(bx(b"mp4a", &entry));
    let mut stbl = full(b"stsd", &stsd, 0);
    stbl.extend(full(b"stts", &be32(&[1, 1, 8000]), 0));
    stbl.extend(full(b"stsc", &be32(&[1, 1, 1, 1]), 0));
    stbl.extend(full(b"stsz", &be32(&[0, 1, sample_bytes]), 0));
    stbl.extend(full(b"stco", &be32(&[1, 0]), 0));
    let mut minf = full(b"smhd", &[0u8; 4], 0);
    minf.extend(bx(b"dinf", &dref));
    minf.extend(bx(b"stbl", &stbl));
    let mut mdia = full(b"mdhd", &mdhd, 0);
    mdia.extend(full(b"hdlr", &hdlr, 0));
    mdia.extend(bx(b"minf", &minf));
    let mut trak = full(b"tkhd", &tkhd, 7);
    trak.extend(bx(b"mdia", &mdia));
    let mut moov = full(b"mvhd", &mvhd, 0);
    moov.extend(bx(b"trak", &trak));
    let mut ftyp = b"isom".to_vec();
    ftyp.extend(be32(&[0]));
    ftyp.extend(b"isomiso2mp41");
    let mut out = bx(b"ftyp", &ftyp);
    out.extend(bx(b"moov", &moov));
    out
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// The control, then the adapter. The control is the same crafted file through ffmpeg with the two options that follow an alias: its output MUST carry the needle, else the file is not live and the
/// adapter's negative proves nothing. Then the adapter: neither its output, its sidecar nor its answer carries the needle, and it did not remux (the sample lives elsewhere).
fn hostile(tag: &str, alias: impl Fn(&World) -> String, needle: impl Fn(&World) -> Vec<u8>, nlvl: u16) {
    let Some(w) = world(tag) else { return };
    let needle = needle(&w);
    let crafted = w.w("crafted.mp4");
    fs::write(&crafted, mp4_with_dref(&alias(&w), u32::try_from(needle.len()).unwrap(), nlvl, nlvl)).unwrap();
    let control = w.w("control.mp4");
    let ran = w.tool(&["-enable_drefs", "1", "-use_absolute_path", "1", "-i", &crafted.to_string_lossy(), "-c", "copy", "-f", "mp4", "-y", &control.to_string_lossy()]);
    let leaked = fs::read(&control).is_ok_and(|b| contains(&b, &needle));
    assert!(leaked, "the crafted file does not leak even with drefs on, so this test proves nothing ({})", String::from_utf8_lossy(&ran.stderr));
    let out = w.art.join("adapter.mp4");
    let res = w.remux(&crafted, &out);
    let mut blobs = Vec::new();
    for name in ["adapter.mp4", "adapter.mp4.json"] {
        blobs.extend(fs::read(w.art.join(name)).unwrap_or_default());
    }
    assert!(!contains(&blobs, &needle), "the adapter carried an external file's bytes into its output");
    assert!(!format!("{res:?}").contains(&String::from_utf8_lossy(&needle).into_owned()), "...or into its answer");
    assert_ne!(text(&res, "state"), "remuxed", "the sample lives in an external file, so nothing was readable to remux: {res:?}");
    assert_eq!(w.leftovers(), Vec::<String>::new(), "no private directory is left");
}

const CANARY: &[u8] = b"IRIS-DREF-CANARY-0123456789abcdef";

#[test]
fn an_absolute_alias_to_a_canary_is_read_by_the_control_and_never_by_the_adapter() {
    hostile(
        "abs",
        |w| {
            let canary = w.w("canary.bin");
            fs::write(&canary, CANARY).unwrap();
            canary.to_string_lossy().replace('/', ":")
        },
        |_| CANARY.to_vec(),
        0,
    );
}

#[test]
fn an_alias_to_etc_hostname_is_read_by_the_control_and_never_by_the_adapter() {
    hostile("host", |_| ":etc:hostname".to_string(), |_| fs::read("/etc/hostname").map(|b| b.trim_ascii().to_vec()).unwrap_or_default(), 0);
}

#[test]
fn a_relative_alias_beside_the_original_is_read_by_the_control_and_never_by_the_adapter() {
    hostile(
        "rel",
        |w| {
            fs::write(w.w("canary.bin"), CANARY).unwrap();
            ":x:canary.bin".to_string()
        },
        |_| CANARY.to_vec(),
        1,
    );
}

#[test]
fn the_argv_never_enables_drefs_or_absolute_paths() {
    for use_ in Use::ALL {
        let argv = iris_media::ffmpeg::argv::build_argv(use_, "/f", "/w/i", "/w/o", iris_media::ffmpeg::argv::Demuxer::Mp4).unwrap().join(" ");
        assert!(!argv.contains("drefs") && !argv.contains("absolute_path"), "{use_:?}: {argv}");
    }
    // and a playlist behind an `ftyp` prefix is read as boxes by the forced mp4 demuxer, never followed
    let Some(w) = world("playlist") else { return };
    for (name, tail) in [("m3u.mp4", &b"#EXTM3U\n#EXTINF:1,\nfile:///etc/hostname\n"[..]), ("concat.mp4", b"ffconcat version 1.0\nfile '/etc/hostname'\n")] {
        let mut body = bx(b"ftyp", b"isom\0\0\0\0isomiso2");
        body.extend_from_slice(tail);
        let src = w.w(name);
        fs::write(&src, body).unwrap();
        let res = w.remux(&src, &w.art.join(format!("o-{name}")));
        assert_ne!(text(&res, "state"), "remuxed", "{res:?}");
        assert!(!w.art.join(format!("o-{name}")).exists());
    }
    assert_eq!(w.leftovers(), Vec::<String>::new());
}

// ---------------------------------------------------------------------------------------------------------------------
// P8-48 review round 2, MED-2: a memory limit that is hit must never end as `remuxed` with a track gone
// ---------------------------------------------------------------------------------------------------------------------

fn boxes(b: &[u8]) -> Vec<([u8; 4], Vec<u8>)> {
    let (mut i, mut out) = (0, Vec::new());
    while i + 8 <= b.len() {
        let n = u32::from_be_bytes(b[i..i + 4].try_into().unwrap()) as usize;
        out.push((b[i + 4..i + 8].try_into().unwrap(), b[i + 8..i + n].to_vec()));
        i += n;
    }
    out
}

/// The audio track's sample tables rewritten to DECLARE `n` samples of one byte each in one chunk (a constant `stsz`, so no table follows and the file stays tiny): a film of 28 KB whose index is
/// 24 bytes a sample in ffmpeg's memory. The review round 2 film.
fn declare(kind: &[u8; 4], body: &[u8], n: u32) -> Vec<u8> {
    match kind {
        b"trak" | b"mdia" | b"minf" | b"stbl" => boxes(body).into_iter().filter(|(k, _)| !matches!(k, b"edts" | b"sbgp" | b"sgpd")).flat_map(|(k, p)| bx(&k, &declare(&k, &p, n))).collect(),
        b"stts" => be32(&[0, 1, n, 1024]),
        b"stsz" => be32(&[0, 1, n]),
        b"stsc" => be32(&[0, 1, 1, n, 1]),
        b"stco" => be32(&[0, 1, 48]),
        _ => body.to_vec(),
    }
}

fn film_declaring(w: &World, n: u32) -> PathBuf {
    let plain = w.w("va.mp4");
    let made = w.tool(&[
        "-f", "lavfi", "-i", "testsrc=size=160x120:rate=25:duration=2", "-f", "lavfi", "-i", "sine=duration=2:sample_rate=48000", "-pix_fmt", "yuv420p", "-c:v", "libx264", "-c:a", "aac", "-y",
        &plain.to_string_lossy(),
    ]);
    assert!(made.status.success(), "the real ffmpeg made no film with sound: {}", String::from_utf8_lossy(&made.stderr));
    let mut out = Vec::new();
    for (k, p) in boxes(&fs::read(&plain).unwrap()) {
        let p = if &k == b"moov" { boxes(&p).into_iter().flat_map(|(kk, x)| bx(&kk, &if &kk == b"trak" && x.windows(4).any(|w| w == b"soun") { declare(b"trak", &x, n) } else { x })).collect() } else { p };
        out.extend(bx(&k, &p));
    }
    let path = w.w(&format!("declares-{n}.mp4"));
    fs::write(&path, out).unwrap();
    path
}

fn packets_of(w: &World, film: &Path) -> (usize, usize) {
    let out = w.tool(&["-i", &film.to_string_lossy(), "-map", "0", "-c", "copy", "-f", "framecrc", "-"]);
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let count = |s: &str| text.lines().filter(|l| l.starts_with(&format!("{s},"))).count();
    (count("0"), count("1"))
}

#[test]
fn a_film_whose_audio_index_does_not_fit_the_memory_limit_is_refused_and_the_same_film_with_a_small_index_is_remuxed() {
    let Some(w) = world("lost") else { return };
    // CONTROL: the same film declaring 94 samples (what 2 s of 48 kHz AAC has) remuxes, with 50 video and 94 audio packets, through the same rule
    let small = film_declaring(&w, 94);
    let out = w.art.join("small.mp4");
    let res = w.remux(&small, &out);
    assert_eq!(text(&res, "state"), "remuxed", "{res:?}");
    assert_eq!(packets_of(&w, &out), (50, 94), "the control keeps every packet");
    // THE FILM THE LIMIT TAKES THE TRACK FROM: 100 million declared samples is about 2.4 GB of index, over the 1.5 GiB the child is given (the limit of 2026-12-13; 768 MiB took the track from a film
    // of 34 million). Without the lost-samples check ffmpeg drops the audio, exits 0, says nothing, and the answer was `remuxed` with 50 video packets and 0 audio (measured, front at d62c7d2b, on the
    // 34 million film under 768 MiB). The limit is a bound on the crafted film's use, which grows with the count it declares, and this is the larger one it still bounds.
    let huge = film_declaring(&w, 100_000_000);
    assert!(fs::metadata(&huge).unwrap().len() < 40_000, "the film is tiny: it is the declared index that is large");
    let out = w.art.join("huge.mp4");
    let res = w.remux(&huge, &out);
    assert_eq!(text(&res, "state"), "unverified:ffmpeg-output", "{res:?}");
    let reason = text(&res, "reason");
    assert!(reason.starts_with("ffmpeg exited 0 but it lost samples: the input declares 1 audio track(s) and the output has 0"), "{reason}");
    assert!(reason.contains("the child's memory limit, or a damaged input") && reason.ends_with("; nothing was written"), "{reason}");
    assert!(!out.exists() && !w.art.join("huge.mp4.json").exists(), "no film and no sidecar were written");
    assert_eq!(w.leftovers(), Vec::<String>::new(), "no private directory is left");
    // THE RULE HELD WITHOUT THE LIMIT: 34 million declared samples (about 816 MB of index) now FITS the 1.5 GiB limit, so the child builds the whole index and still cannot copy 34 million samples out
    // of a 28 KB file: it keeps the 28,755 the file holds. The frozen Python, which has no limit, answers `remuxed` on this film with those 28,755 audio packets of the 34 million it declares. A copy
    // short of what the input declares is refused whatever the cause, under the default bounds and with a limit nothing near it (8 GiB) alike.
    let big = film_declaring(&w, 34_000_000);
    let door = Door::new(&w.env);
    for (tag, bounds) in [("default", Bounds::default()), ("roomy", Bounds { data_bytes: 8 << 30, ..Bounds::default() })] {
        let out2 = w.art.join(format!("big-{tag}.mp4"));
        let req = Request { source: &big.to_string_lossy(), out: &out2.to_string_lossy(), outside_root: false, timeout_s: None };
        let res = pipeline(Use::Remux, &w.env, &door, &req, &bounds, &w.found);
        assert_eq!(text(&res, "state"), "unverified:ffmpeg-output", "{tag}: {res:?}");
        assert!(text(&res, "reason").contains("audio track 1 declares 34000000 samples in the input and the output holds "), "{tag}: {res:?}");
        assert!(!out2.exists(), "{tag}: nothing was written");
    }
    assert_eq!(w.leftovers(), Vec::<String>::new(), "no private directory is left");
}

// ---------------------------------------------------------------------------------------------------------------------
// D-20a, the owner's ruling of 2026-12-13: the memory limit is 1.5 GiB, because 768 MiB refused a legitimate file
// ---------------------------------------------------------------------------------------------------------------------

/// The real ffmpeg makes an 8-channel 48 kHz Vorbis file of 40 s in the world's private directory (the shape the audit's measurement found `loudnorm` needs 900 to 1000 MiB for).
fn eight_channel_vorbis(w: &World) -> PathBuf {
    let path = w.w("eight.ogg");
    let made = w.tool(&["-f", "lavfi", "-i", "sine=duration=40:sample_rate=48000", "-ac", "8", "-c:a", "libvorbis", "-y", &path.to_string_lossy()]);
    assert!(made.status.success(), "the real ffmpeg made no 8-channel Vorbis file: {}", String::from_utf8_lossy(&made.stderr));
    path
}

fn loudnorm_with(w: &World, source: &Path, out: &Path, bounds: &Bounds) -> Value {
    let door = Door::new(&w.env);
    let req = Request { source: &source.to_string_lossy(), out: &out.to_string_lossy(), outside_root: false, timeout_s: None };
    pipeline(Use::Loudnorm, &w.env, &door, &req, bounds, &w.found)
}

#[test]
fn an_eight_channel_48khz_vorbis_file_passes_loudnorm_under_the_default_memory_limit() {
    let Some(w) = world("vorbis8") else { return };
    let source = eight_channel_vorbis(&w);
    assert!(fs::metadata(&source).unwrap().len() < 1 << 20, "the input is small: it is the filter's memory that is large");
    assert_eq!(Bounds::default().data_bytes, 1536 << 20, "the default under test is the ruled 1.5 GiB");
    // THE FILE PASSES under the default bounds, and the result is a film with sound (the same file and use were `unverified:ffmpeg-failed` under 768 MiB)
    let out = w.art.join("eight.mp4");
    let res = loudnorm_with(&w, &source, &out, &Bounds::default());
    assert_eq!(text(&res, "state"), "normalised", "{res:?}");
    assert!(out.exists(), "the normalised film was written");
    let framed = w.tool(&["-i", &out.to_string_lossy(), "-map", "0:a", "-c", "copy", "-f", "framecrc", "-"]);
    assert!(String::from_utf8_lossy(&framed.stdout).lines().filter(|l| l.starts_with("0,")).count() > 100, "the output holds the audio: {}", String::from_utf8_lossy(&framed.stderr));
    assert_eq!(w.leftovers(), Vec::<String>::new(), "no private directory is left");
    // THE CONTROL (what the ruling was about): under the first value, 768 MiB, this same file ended by the child's own allocation error. Measured with the static 7.0.2; another build may need
    // less, and then the control says so and does not fail the pass above.
    let old = Bounds { data_bytes: 768 << 20, ..Bounds::default() };
    let refused = loudnorm_with(&w, &source, &w.art.join("eight-old.mp4"), &old);
    if w.found.version_line.as_deref().is_some_and(|v| v.contains("7.0.2")) {
        assert_eq!(text(&refused, "state"), "unverified:ffmpeg-failed", "the control: this file does not fit 768 MiB: {refused:?}");
        assert!(!w.art.join("eight-old.mp4").exists());
    } else {
        eprintln!("control not asserted: {:?} is not the ffmpeg 7.0.2 the 768 MiB figure was measured with (state {:?})", w.found.version_line, text(&refused, "state"));
    }
    assert_eq!(w.leftovers(), Vec::<String>::new(), "no private directory is left");
}
