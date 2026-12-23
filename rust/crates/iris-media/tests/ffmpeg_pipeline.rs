//! P8-48 stage 2: one use of the `ffmpeg` adapter (`iris_media::ffmpeg::pipeline`), on stand-in programs. No real ffmpeg is needed or run (`ffmpeg_pipeline_real.rs` runs the real one when the box has it).
//!
//! What is held here is the frozen `_pipeline`'s contract, library-side: what the child is handed (the template and private names only), what a bound does (a capped write, a timeout, a failure, a
//! hard link, junk) and what is left afterwards (nothing: the output directory is as it was, the temporary directory is empty and no process is running), the other two uses through the same code, and
//! D-20 (a file created after the check is never overwritten). Each case runs in a private root with its own `TMPDIR` and artifact root, so "nothing left behind" is a listing of directories that
//! began empty. The process's own `IRIS_FFMPEG` and `PATH` are never read: every case names the binary it runs.

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use iris_media::ffmpeg::argv::{build_argv, Demuxer};
use iris_media::ffmpeg::detect::{detect_located, locate_in, Detected};
use iris_media::ffmpeg::pipeline::{pipeline, Request};
use iris_media::ffmpeg::{Bounds, Use};
use iris_proc::snapshot;
use iris_state::outpath::Door;
use iris_verdict::Value;

/// A tiny mp4 whose box tree parses and carries a duration (`mvhd` 2.5 s): what a stand-in "ffmpeg" hands back, so the whole pipeline (sidecar included) runs on a box with no ffmpeg.
fn good_mp4() -> Vec<u8> {
    fn bx(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = ((8 + payload.len()) as u32).to_be_bytes().to_vec();
        out.extend_from_slice(kind);
        out.extend_from_slice(payload);
        out
    }
    let mut mvhd = vec![0u8; 4];
    mvhd.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
    mvhd.extend_from_slice(&1000u32.to_be_bytes());
    mvhd.extend_from_slice(&2500u32.to_be_bytes());
    mvhd.extend_from_slice(&[0u8; 80]);
    let mut out = bx(b"ftyp", b"isom\0\0\0\0isomiso2");
    out.extend(bx(b"moov", &bx(b"mvhd", &mvhd)));
    out.extend(bx(b"mdat", &[0u8; 16]));
    out
}

fn wav_bytes() -> Vec<u8> {
    let mut out = b"RIFF".to_vec();
    out.extend_from_slice(&36u32.to_le_bytes());
    out.extend_from_slice(b"WAVEfmt ");
    out.extend_from_slice(&[16, 0, 0, 0, 1, 0, 1, 0, 0x40, 0x1f, 0, 0, 0x80, 0x3e, 0, 0, 2, 0, 16, 0]);
    out.extend_from_slice(b"data\0\0\0\0");
    out
}

/// The probe half of every stand-in: `-version` and the five listings of a capable build, then the body for a USE (a command line with `-i`).
const PROBE: &str = r#"#!/bin/sh
case "$*" in
*-version*) echo "ffmpeg version 9.9.9-stub Copyright (c) the stub authors"; exit 0;;
*-demuxers*) printf 'File formats:\n D. = Demuxing supported\n ---\n D  mov,mp4,m4a,3gp,3g2,mj2 Description of mov\n D  wav                Description of wav\n'; exit 0;;
*-muxers*) printf 'File formats:\n .E = Muxing supported\n ---\n  E mp4                Description of mp4\n  E webm               Description of webm\n'; exit 0;;
*-decoders*) printf 'Decoders:\n V..... = Video\n ---\n A....D aac                Description of aac\n A....D pcm_s16le          Description of pcm_s16le\n'; exit 0;;
*-encoders*) printf 'Encoders:\n V..... = Video\n ---\n A....D aac                Description of aac\n'; exit 0;;
*-filters*) printf 'Filters:\n  T.. = Timeline support\n  A = Audio input/output\n ... loudnorm           A->A       Description of loudnorm\n'; exit 0;;
esac
for last; do :; done
dst=${last#file:}
prev=""
for a in "$@"; do
  if [ "$prev" = "-i" ]; then src=${a#file:}; fi
  prev=$a
done
"#;

struct World {
    root: PathBuf,
    tmp: PathBuf,
    art: PathBuf,
    env: HashMap<String, String>,
}

impl World {
    fn new(tag: &str) -> World {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!("iris-ffpipe-{tag}-{}-{}", std::process::id(), NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
        fs::create_dir_all(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let root = root.canonicalize().unwrap();
        let (tmp, art, home) = (root.join("tmp"), root.join("art"), root.join("home"));
        for d in [&tmp, &art, &home, &root.join("w")] {
            fs::create_dir_all(d).unwrap();
            fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let env = HashMap::from([
            ("TMPDIR".to_string(), tmp.to_string_lossy().into_owned()),
            ("IRIS_ARTIFACT_ROOT".to_string(), art.to_string_lossy().into_owned()),
            ("HOME".to_string(), home.to_string_lossy().into_owned()),
        ]);
        fs::write(root.join("good.mp4"), good_mp4()).unwrap();
        World { root, tmp, art, env }
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    /// A stand-in at `<root>/ffmpeg`: the probe half, then `body` for a use. `{good}` in `body` is the path of the tiny good mp4, `{root}` this world's directory.
    fn stub(&self, body: &str) -> PathBuf {
        let path = self.p("ffmpeg");
        let body = body.replace("{good}", &self.p("good.mp4").to_string_lossy()).replace("{root}", &self.root.to_string_lossy());
        fs::write(&path, format!("{PROBE}{body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        settle(&path);
        path
    }

    fn detect(&self, stub: &Path) -> Detected {
        let loc = locate_in(Some(stub.as_os_str()), None);
        let found = detect_located(&self.env, true, &loc, &Bounds::default());
        assert!(found.available && found.capabilities.get(Use::Remux), "the stand-in is a capable build: {found:?}");
        found
    }

    fn source(&self, name: &str, bytes: &[u8]) -> String {
        let path = self.p("w").join(name);
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).unwrap();
        }
        fs::write(&path, bytes).unwrap();
        path.to_string_lossy().into_owned()
    }

    fn run(&self, use_: Use, found: &Detected, source: &str, out: &str, bounds: &Bounds, timeout_s: Option<f64>) -> Value {
        let door = Door::new(&self.env);
        let req = Request { source, out, outside_root: false, timeout_s };
        pipeline(use_, &self.env, &door, &req, bounds, found)
    }

    fn listing(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }

    /// Nothing is left of a run that wrote no film: the artifact root and the temporary directory are as they began (empty).
    fn assert_nothing_left(&self) {
        assert_eq!(World::listing(&self.art), Vec::<String>::new(), "nothing was written to the output directory");
        assert_eq!(World::listing(&self.tmp), Vec::<String>::new(), "no private directory is left in the temporary directory");
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// A script written a moment ago can be `ETXTBSY` for the few milliseconds another test thread's fork holds its write descriptor: wait until it can be started.
fn settle(path: &Path) {
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        match std::process::Command::new(path).arg("-version").output() {
            Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) && Instant::now() < end => std::thread::sleep(Duration::from_millis(10)),
            Err(e) => panic!("the stand-in does not start: {e}"),
            Ok(_) => return,
        }
    }
}

fn text(v: &Value, key: &str) -> String {
    match v.get(key) {
        Some(Value::Str(s)) => s.clone(),
        other => format!("<{other:?}>"),
    }
}

fn running(pid: u32) -> bool {
    snapshot::read(pid).is_some_and(|s| s.is_running())
}

fn read_pid(path: &Path) -> Option<u32> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

#[test]
fn the_argv_the_child_received_is_the_template_with_private_names_and_nothing_else() {
    let w = World::new("argv");
    let log = w.p("calls.log");
    let stub = w.stub(&format!("printf '%s\\n' \"$@\" > '{}'\npwd > '{}.cwd'\nenv | sort > '{}.env'\ncp '{{good}}' \"$dst\"", log.display(), log.display(), log.display()));
    let found = w.detect(&stub);
    // a name with a colon, a space, a quote and a bidi override: none of it can reach argv
    let source = w.source("a:b q'uote \u{202e}.mp4", b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomiso2");
    let out = w.art.join("o.mp4").to_string_lossy().into_owned();
    let res = w.run(Use::Remux, &found, &source, &out, &Bounds::default(), None);
    assert_eq!(text(&res, "state"), "remuxed", "{res:?}");
    let argv: Vec<String> = fs::read_to_string(&log).unwrap().lines().map(str::to_string).collect();
    let input = argv[argv.iter().position(|t| t == "-i").unwrap() + 1].strip_prefix("file:").unwrap().to_string();
    let private = Path::new(&input).parent().unwrap().to_path_buf();
    assert!(private.starts_with(&w.tmp), "{input}");
    assert!(private.file_name().unwrap().to_string_lossy().starts_with("iris-ffmpeg-p"), "{input}");
    let exe = found.path.clone().unwrap();
    let want = build_argv(Use::Remux, &exe, &format!("{}/source.bin", private.display()), &format!("{}/result.mp4", private.display()), Demuxer::Mp4).unwrap();
    // argv[0] is the binary itself and is not part of what the stand-in receives as `$@`
    assert_eq!(argv, want[1..].to_vec(), "the child received the fixed template, token for token");
    assert!(!argv.iter().any(|t| t == "-y" || t == "-fs"), "never -y, never -fs");
    // (the equality above already says it: no token of the caller's, not the name, not the output, not the directory they live in, is among them)
    let joined = argv.join(" ");
    for caller in ["a:b", "uote", "o.mp4", "in.mp4", w.p("w").to_string_lossy().as_ref(), w.art.to_string_lossy().as_ref()] {
        assert!(!joined.contains(caller), "{caller:?} reached argv: {joined}");
    }
    assert_eq!(fs::read_to_string(format!("{}.cwd", log.display())).unwrap().trim(), private.to_string_lossy(), "the working directory is the private one");
    let env: Vec<String> = fs::read_to_string(format!("{}.env", log.display())).unwrap().lines().map(|l| l.split('=').next().unwrap().to_string()).filter(|n| n != "PWD" && n != "OLDPWD" && n != "_" && n != "SHLVL").collect();
    assert_eq!(env, ["AV_LOG_FORCE_NOCOLOR", "HOME", "LC_ALL", "NO_COLOR", "PATH", "TMPDIR"], "exactly the six variables, nothing of the caller's");
    // the run leaves the film and its sidecar and nothing else
    assert_eq!(World::listing(&w.art), ["o.mp4", "o.mp4.json"]);
    assert_eq!(World::listing(&w.tmp), Vec::<String>::new(), "the private directory is gone");
}

#[test]
fn a_child_that_writes_past_a_lowered_cap_is_stopped_and_leaves_nothing() {
    let w = World::new("cap");
    // `dd` IS the leader (`exec`), so its death by SIGXFSZ is the status the pipeline reads (a shell would survive it and say 153)
    let stub = w.stub("exec dd if=/dev/zero of=\"$dst\" bs=1024 count=1024 2>/dev/null");
    let found = w.detect(&stub);
    let source = w.source("in.mp4", b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomiso2");
    // the cap a use runs under is the largest input plus the slack: 64 KiB and 4 KiB here, so a 1 MiB write is far past it
    let bounds = Bounds { max_input_bytes: 64 * 1024, output_slack_bytes: 4 * 1024, ..Bounds::default() };
    let res = w.run(Use::Remux, &found, &source, &w.art.join("o.mp4").to_string_lossy(), &bounds, None);
    assert_eq!(text(&res, "state"), "unverified:ffmpeg-failed", "{res:?}");
    assert!(text(&res, "reason").contains("ffmpeg exited -25: it said nothing; nothing was written"), "{res:?}");
    w.assert_nothing_left();
    // the control: the same stand-in under the default cap writes its megabyte, and the pipeline then refuses what is not a film, so the cap is what stopped the first
    let res = w.run(Use::Remux, &found, &source, &w.art.join("o.mp4").to_string_lossy(), &Bounds::default(), None);
    assert_eq!(text(&res, "state"), "unverified:ffmpeg-output", "{res:?}");
    w.assert_nothing_left();
}

#[test]
fn a_child_that_cannot_get_the_memory_it_asks_for_is_the_failed_ffmpeg_state_and_leaves_nothing() {
    // D-20a (2): the stand-in zero-fills 300 MiB, as an ffmpeg that builds an index for a million samples it was told about does. Under a 128 MiB `RLIMIT_DATA` the allocation fails and it
    // ends by its own error; under the default it succeeds (the control: the memory limit is what stopped the first)
    let w = World::new("data");
    let stub = w.stub("exec /usr/bin/python3 -c 'b = bytearray(300 << 20)'");
    let found = w.detect(&stub);
    let source = w.source("in.mp4", b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomiso2");
    let lowered = Bounds { data_bytes: 128 * 1024 * 1024, ..Bounds::default() };
    let res = w.run(Use::Remux, &found, &source, &w.art.join("o.mp4").to_string_lossy(), &lowered, None);
    assert_eq!(text(&res, "state"), "unverified:ffmpeg-failed", "{res:?}");
    assert_eq!(text(&res, "reason"), "ffmpeg exited 1: MemoryError; nothing was written", "{res:?}");
    w.assert_nothing_left();
    let res = w.run(Use::Remux, &found, &source, &w.art.join("o.mp4").to_string_lossy(), &Bounds::default(), None);
    assert_eq!(text(&res, "state"), "unverified:ffmpeg-output", "the control: with the default limit it allocates, exits 0 and leaves no film: {res:?}");
    w.assert_nothing_left();
}

#[test]
fn a_timeout_takes_the_leader_and_its_grandchild_and_leaves_nothing() {
    let w = World::new("timeout");
    let stub = w.stub("echo $$ > '{root}/leader'\nsleep 600 &\necho $! > '{root}/grandchild'\nwait");
    let found = w.detect(&stub);
    let source = w.source("in.mp4", b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomiso2");
    let started = Instant::now();
    let res = w.run(Use::Remux, &found, &source, &w.art.join("o.mp4").to_string_lossy(), &Bounds::default(), Some(1.0));
    assert!(started.elapsed() < Duration::from_secs(30), "the bound ended the run");
    assert_eq!(text(&res, "state"), "unverified:ffmpeg-timeout", "{res:?}");
    assert_eq!(text(&res, "reason"), "ffmpeg did not finish within 1s and its process group was taken; nothing was written");
    let (leader, grandchild) = (read_pid(&w.p("leader")).expect("the stand-in ran"), read_pid(&w.p("grandchild")).expect("it started a grandchild"));
    let end = Instant::now() + Duration::from_secs(10);
    while (running(leader) || running(grandchild)) && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!running(leader) && !running(grandchild), "no process is left: leader {leader}, grandchild {grandchild}");
    w.assert_nothing_left();
}

#[test]
fn a_failure_is_named_with_the_childs_last_line_and_leaves_nothing() {
    let w = World::new("fail");
    let stub = w.stub("printf 'noise\\nstub says no \\033[31mred\\n' >&2\nexit 3");
    let found = w.detect(&stub);
    let source = w.source("in.mp4", b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomiso2");
    let res = w.run(Use::Remux, &found, &source, &w.art.join("o.mp4").to_string_lossy(), &Bounds::default(), None);
    assert_eq!(text(&res, "state"), "unverified:ffmpeg-failed");
    let reason = text(&res, "reason");
    assert!(reason.starts_with("ffmpeg exited 3: stub says no "), "{reason}");
    assert!(!reason.contains('\u{1b}'), "what the child printed is escaped before it reaches a sentence: {reason:?}");
    assert!(reason.ends_with("; nothing was written"), "{reason}");
    w.assert_nothing_left();
}

#[test]
fn an_output_that_fails_its_checks_is_never_kept() {
    for (tag, body, why) in [
        ("none", "exit 0", "left no output file"),
        ("empty", ": > \"$dst\"", "left an empty output"),
        ("junk", "printf 'this is not an mp4 file at all' > \"$dst\"", "its output is not a readable mp4 ("),
        ("link", "ln -s /etc/hostname \"$dst\"", "left something other than a regular file as its output"),
        ("hardlink", "ln \"$src\" \"$dst\"", "left an output with more than one link"),
    ] {
        let w = World::new(tag);
        let found = w.detect(&w.stub(body));
        let source = w.source("in.mp4", b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomiso2");
        let res = w.run(Use::Remux, &found, &source, &w.art.join("o.mp4").to_string_lossy(), &Bounds::default(), None);
        assert_eq!(text(&res, "state"), "unverified:ffmpeg-output", "{tag}: {res:?}");
        assert!(text(&res, "reason").starts_with(&format!("ffmpeg exited 0 but {why}")), "{tag}: {res:?}");
        assert!(text(&res, "reason").ends_with("; nothing was written"), "{tag}: {res:?}");
        w.assert_nothing_left();
    }
}

#[test]
fn a_file_created_after_the_check_is_never_overwritten_and_the_answer_is_the_checks_own() {
    // D-20: the stand-in is the writer that wins the race: it makes the film's name while the run is in flight, after the pipeline's "already exists" check and before its write
    let w = World::new("d20");
    let out = w.art.join("o.mp4");
    let stub = w.stub(&format!("printf 'somebody else wrote this first' > '{}'\ncp '{{good}}' \"$dst\"", out.display()));
    let found = w.detect(&stub);
    let source = w.source("in.mp4", b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomiso2");
    let res = w.run(Use::Remux, &found, &source, &out.to_string_lossy(), &Bounds::default(), None);
    assert_eq!(text(&res, "state"), "refused:out-exists", "{res:?}");
    assert_eq!(
        text(&res, "reason"),
        format!("{} already exists, and iris never replaces a file with a derived one; remove it (or name another output) and run this again", out.display()),
        "the sentence the check gives, word for word"
    );
    assert_eq!(fs::read(&out).unwrap(), b"somebody else wrote this first", "the file that won the race is kept, its bytes unchanged");
    assert_eq!(World::listing(&w.art), ["o.mp4"], "no sidecar and no temporary beside it");
    assert_eq!(World::listing(&w.tmp), Vec::<String>::new());
    // a file that was there BEFORE is refused by the check itself, with the same answer, and the stand-in is never run
    let ran = w.p("ran");
    let stub = w.stub(&format!("echo ran > '{}'\ncp '{{good}}' \"$dst\"", ran.display()));
    let found = w.detect(&stub);
    let res = w.run(Use::Remux, &found, &source, &out.to_string_lossy(), &Bounds::default(), None);
    assert_eq!(text(&res, "state"), "refused:out-exists");
    assert!(!ran.exists(), "the check came first: nothing ran");
    // the control: with the name free the same stand-in remuxes
    fs::remove_file(&out).unwrap();
    let res = w.run(Use::Remux, &found, &source, &out.to_string_lossy(), &Bounds::default(), None);
    assert_eq!(text(&res, "state"), "remuxed", "{res:?}");
}

#[test]
fn a_sidecar_that_cannot_be_written_takes_the_film_back_out() {
    // the stand-in makes the sidecar's name a DIRECTORY: the film is written, the sidecar cannot be, and only the film just written is removed
    let w = World::new("sidecar");
    let out = w.art.join("o.mp4");
    let stub = w.stub(&format!("mkdir '{}.json'\ncp '{{good}}' \"$dst\"", out.display()));
    let found = w.detect(&stub);
    let source = w.source("in.mp4", b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomiso2");
    let res = w.run(Use::Remux, &found, &source, &out.to_string_lossy(), &Bounds::default(), None);
    assert_eq!(text(&res, "state"), "unverified:sidecar", "{res:?}");
    assert!(text(&res, "reason").ends_with("), so the film was removed"), "{res:?}");
    assert_eq!(World::listing(&w.art), ["o.mp4.json"], "the film is gone and the stranger's directory is untouched");
}

#[test]
fn the_other_two_uses_run_through_the_same_pipeline_and_name_themselves() {
    let w = World::new("uses");
    let stub = w.stub("cp '{good}' \"$dst\"");
    let found = w.detect(&stub);
    let wav = w.source("in.wav", &wav_bytes());
    for (use_, state, out) in [(Use::Aac, "transcoded", "a.mp4"), (Use::Loudnorm, "normalised", "l.mp4")] {
        let res = w.run(use_, &found, &wav, &w.art.join(out).to_string_lossy(), &Bounds::default(), None);
        assert_eq!(text(&res, "state"), state, "{res:?}");
        assert_eq!(text(&res, "use"), use_.name());
        let sidecar = iris_script::pyjson::loads_text(&fs::read(w.art.join(format!("{out}.json"))).unwrap()).unwrap();
        let block = match sidecar.get("post") {
            Some(Value::List(l)) => l[0].clone(),
            other => panic!("{other:?}"),
        };
        assert_eq!(text(&block, "use"), use_.name());
        let shape = match block.get("argv_shape") {
            Some(Value::List(l)) => l.iter().map(text_of).collect::<Vec<_>>(),
            other => panic!("{other:?}"),
        };
        assert_eq!(shape.iter().any(|t| t == "-af"), use_ == Use::Loudnorm, "{shape:?}");
        assert!(shape.windows(2).any(|p| p[0] == "-f" && p[1] == "wav"), "the demuxer is the sniffed one: {shape:?}");
    }
    // a wav is not an mp4: a remux refuses it before anything runs, by the file's own first bytes
    let res = w.run(Use::Remux, &found, &wav, &w.art.join("r.mp4").to_string_lossy(), &Bounds::default(), None);
    assert_eq!(text(&res, "state"), "refused:input");
    assert_eq!(text(&res, "reason"), "in.wav is not an mp4 (its first bytes carry no `ftyp`), and the demuxer is forced, never probed");
}

fn text_of(v: &Value) -> String {
    match v {
        Value::Str(s) => s.clone(),
        other => format!("<{other:?}>"),
    }
}

// ---------------------------------------------------------------------------
// P8-48 review round 2, MED-2: a remux is a stream copy, so a run that lost samples is never a success
// ---------------------------------------------------------------------------

fn bx(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut out = ((8 + payload.len()) as u32).to_be_bytes().to_vec();
    out.extend_from_slice(kind);
    out.extend_from_slice(payload);
    out
}

/// One `trak` of `handler` (`vide` or `soun`) whose sample table DECLARES `samples` samples of one byte each (a constant `sample_size`, so no table follows, as the report's film does).
fn trak(handler: &[u8; 4], samples: u32, compact: bool) -> Vec<u8> {
    let mut hdlr = vec![0u8; 8];
    hdlr.extend_from_slice(handler);
    hdlr.extend_from_slice(&[0u8; 13]);
    let size_box = if compact {
        // `stz2`: version and flags, three reserved bytes and a field size of 8, then the count (what ffmpeg reads, and the frozen reader does not)
        let mut p = vec![0u8; 4];
        p.extend_from_slice(&[0, 0, 0, 8]);
        p.extend_from_slice(&samples.to_be_bytes());
        p.extend(vec![1u8; samples as usize]);
        bx(b"stz2", &p)
    } else {
        let mut p = vec![0u8; 4];
        p.extend_from_slice(&1u32.to_be_bytes());
        p.extend_from_slice(&samples.to_be_bytes());
        bx(b"stsz", &p)
    };
    bx(b"trak", &bx(b"mdia", &[bx(b"hdlr", &hdlr), bx(b"minf", &bx(b"stbl", &size_box))].concat()))
}

/// An mp4 with `mvhd` 2.5 s and the given tracks, in that order.
fn film_of(tracks: &[Vec<u8>]) -> Vec<u8> {
    let mut mvhd = vec![0u8; 4];
    mvhd.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
    mvhd.extend_from_slice(&1000u32.to_be_bytes());
    mvhd.extend_from_slice(&2500u32.to_be_bytes());
    mvhd.extend_from_slice(&[0u8; 80]);
    let mut moov = bx(b"mvhd", &mvhd);
    for t in tracks {
        moov.extend_from_slice(t);
    }
    let mut out = bx(b"ftyp", b"isom\0\0\0\0isomiso2");
    out.extend(bx(b"moov", &moov));
    out.extend(bx(b"mdat", &[0u8; 16]));
    out
}

#[test]
fn a_remux_whose_output_lost_samples_or_a_track_is_never_a_success_and_writes_nothing() {
    let input = film_of(&[trak(b"vide", 50, false), trak(b"soun", 94, false)]);
    // (tag, what the stand-in hands back, the sentence's own part)
    let cases: [(&str, Vec<u8>, &str); 4] = [
        ("audio-gone", film_of(&[trak(b"vide", 50, false)]), "it lost samples: the input declares 1 audio track(s) and the output has 0"),
        ("audio-short", film_of(&[trak(b"vide", 50, false), trak(b"soun", 0, false)]), "it lost samples: the input declares 1 audio track(s) and the output has 0"),
        ("audio-fewer", film_of(&[trak(b"vide", 50, false), trak(b"soun", 93, false)]), "it lost samples: audio track 1 declares 94 samples in the input and the output holds 93"),
        ("video-fewer", film_of(&[trak(b"vide", 49, false), trak(b"soun", 94, false)]), "it lost samples: video track 1 declares 50 samples in the input and the output holds 49"),
    ];
    for (tag, output, part) in cases {
        let w = World::new(tag);
        fs::write(w.p("short.mp4"), &output).unwrap();
        let found = w.detect(&w.stub("cp '{root}/short.mp4' \"$dst\""));
        let source = w.source("in.mp4", &input);
        let res = w.run(Use::Remux, &found, &source, &w.art.join("o.mp4").to_string_lossy(), &Bounds::default(), None);
        assert_eq!(text(&res, "state"), "unverified:ffmpeg-output", "{tag}: {res:?}");
        let reason = text(&res, "reason");
        assert!(reason.starts_with(&format!("ffmpeg exited 0 but {part}")), "{tag}: {reason}");
        assert!(reason.contains("the child's memory limit, or a damaged input") && reason.ends_with("; nothing was written"), "{tag}: {reason}");
        w.assert_nothing_left();
    }
}

#[test]
fn a_remux_that_kept_every_sample_is_a_success_whatever_order_the_tracks_come_in() {
    // the template maps all video and then all audio: an input that lists its audio first comes out video first, and the counts are compared per kind
    let w = World::new("kept");
    fs::write(w.p("out.mp4"), film_of(&[trak(b"vide", 50, false), trak(b"soun", 94, false)])).unwrap();
    let found = w.detect(&w.stub("cp '{root}/out.mp4' \"$dst\""));
    let source = w.source("in.mp4", &film_of(&[trak(b"soun", 94, false), trak(b"vide", 50, false)]));
    let res = w.run(Use::Remux, &found, &source, &w.art.join("o.mp4").to_string_lossy(), &Bounds::default(), None);
    assert_eq!(text(&res, "state"), "remuxed", "{res:?}");
    // a track the input declares EMPTY is not expected in the output, and a track of another kind (a timecode, a text track) is not copied by the template at all
    let w = World::new("empty-track");
    fs::write(w.p("out.mp4"), film_of(&[trak(b"vide", 50, false)])).unwrap();
    let found = w.detect(&w.stub("cp '{root}/out.mp4' \"$dst\""));
    let source = w.source("in.mp4", &film_of(&[trak(b"vide", 50, false), trak(b"soun", 0, false), trak(b"tmcd", 7, false)]));
    let res = w.run(Use::Remux, &found, &source, &w.art.join("o.mp4").to_string_lossy(), &Bounds::default(), None);
    assert_eq!(text(&res, "state"), "remuxed", "{res:?}");
}

#[test]
fn a_track_declared_in_a_compact_size_box_is_counted_too() {
    // `stz2` is a box ffmpeg reads and the frozen reader does not: a hostile file could pick it to dodge the count
    let w = World::new("stz2");
    fs::write(w.p("short.mp4"), film_of(&[trak(b"vide", 50, false)])).unwrap();
    let found = w.detect(&w.stub("cp '{root}/short.mp4' \"$dst\""));
    let source = w.source("in.mp4", &film_of(&[trak(b"vide", 50, false), trak(b"soun", 94, true)]));
    let res = w.run(Use::Remux, &found, &source, &w.art.join("o.mp4").to_string_lossy(), &Bounds::default(), None);
    assert_eq!(text(&res, "state"), "unverified:ffmpeg-output", "{res:?}");
    assert!(text(&res, "reason").contains("the input declares 1 audio track(s) and the output has 0"), "{res:?}");
    w.assert_nothing_left();
}

#[test]
fn the_other_two_uses_are_not_held_to_the_copy_rule() {
    // an encode changes its sample count by design: a loudnorm of a 94-sample audio track to a 2-sample film is not a loss this rule can see
    let w = World::new("encode");
    let found = w.detect(&w.stub("cp '{good}' \"$dst\""));
    let wav = w.source("in.wav", &wav_bytes());
    let res = w.run(Use::Loudnorm, &found, &wav, &w.art.join("l.mp4").to_string_lossy(), &Bounds::default(), None);
    assert_eq!(text(&res, "state"), "normalised", "{res:?}");
}
