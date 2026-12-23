//! `iris cut --audio FILE --audio-normalize` (P8-48 stage 4), the SHIPPED front binary run for real against the frozen `bin/iris` in ONE private root: every answer is Rust's, equal to the Python's
//! byte for byte, and what is left behind is nothing.
//!
//! * `the_normalise_answers_are_native_and_the_pythons_own`: `ffmpeg` absent, incapable, failing, past its bound's cousin (a log flood), writing junk, writing a film with no audio in it (the SECOND judging
//!   of the normalised file, with the Python's `the normalised file: ` prefix), the input changed between the two reads (the stand-in rewrites the caller's file when it is probed), and a normalise that works and
//!   is followed by the pass's own failure; each stamped `rust`, with no `iris-cut-audio-` or `iris-ffmpeg-` directory and no process left and the output directory untouched;
//! * `the_adapter_is_given_the_template_and_private_names`: the argv the stand-in saw is the `loudnorm` template over names iris chose, and its working directory is the private one;
//! * `ctrl_c_during_a_hung_normalise_leaves_no_process_and_no_directory`: the interrupt scope is installed BEFORE the judging (which now runs a child for up to 300 s), the child's group and BOTH private
//!   directories go, and the front ends BY the signal;
//! * `the_timeout_is_held_by_the_media_crates_test` (not here): the bound cannot be lowered through the shipped binary, so `iris-media/tests/cut_normalize_front.rs` runs the same request with a lowered
//!   bound against the frozen module.
//!
//! The frozen `bin/iris` is not run here: its answers are RECORDED (`tests/data/frozen/cut_normalize_native.json`, one run of the frozen tree at the cutover, the `iris/` tree `c1b1bc7e`, not `f22224b` (`frozen_said::PROVENANCE`), read through `frozen_said`), and a
//! recording that is missing, or a request it does not hold, FAILS the test.
#![cfg(unix)]

mod frozen_said;

fn text(o: &Output) -> (String, String, Option<i32>) {
    (String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned(), o.status.code())
}

/// The request through the front (stamped), and what the frozen Python answered to it in the same private root (RECORDED at the cutover, `tests/data/frozen/cut_normalize_native.json`; its root
/// is `$ROOT`). Returns `(front, the Python's answer, the front's stamp)`.
fn both(root: &Root, ffmpeg: &Path, argv: &[&str], reset: &dyn Fn()) -> (Output, Output, String) {
    let log = root.p("impl.log");
    let _ = std::fs::remove_file(&log);
    reset();
    let theirs = frozen_said::output_of(&frozen_said::said("cut_normalize_native", &[("$ROOT", root.path.to_str().unwrap())]));
    reset();
    let mine = root.command(&front(), ffmpeg).env("IRIS_IMPL_LOG", &log).args(argv).output().expect("the front did not start");
    (mine, theirs, std::fs::read_to_string(&log).unwrap_or_default())
}

use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use iris_script::{pyjson, pyrepr};
use iris_verdict::Value;

fn front() -> PathBuf {
    assert!(!iris_front::CONFORMANCE_BUILD, "these tests judge the shipped build: run `cargo test` without --features conformance");
    PathBuf::from(env!("CARGO_BIN_EXE_iris"))
}

fn base64(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => break,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

/// The take and its sidecar, which pass every check of `iris cut` before a browser.
fn take_fixture() -> (Vec<u8>, Value) {
    let doc = pyjson::loads_text(include_bytes!("data/cut-take-fixture.json")).expect("the fixture parses");
    (base64(doc.get("take_base64").and_then(Value::as_str).unwrap()), doc.get("sidecar").unwrap().clone())
}

/// The caller's audio (a 0.25 s 8 kHz mono wav) and what the real ffmpeg made of it through the adapter's `loudnorm` template (an m4a the audio door accepts).
fn audio_fixture() -> (Vec<u8>, Vec<u8>) {
    let doc = pyjson::loads_text(include_bytes!("data/cut-normalize-audio.json")).expect("the fixture parses");
    (base64(doc.get("wav_base64").and_then(Value::as_str).unwrap()), base64(doc.get("norm_mp4_base64").and_then(Value::as_str).unwrap()))
}

/// An mp4 the box-tree reader parses and gives a duration (`mvhd` 2.5 s), with no audio track in it: it passes the adapter's output check and fails the audio door.
fn silent_mp4() -> Vec<u8> {
    fn bx(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = ((8 + payload.len()) as u32).to_be_bytes().to_vec();
        out.extend_from_slice(kind);
        out.extend_from_slice(payload);
        out
    }
    let mut mvhd = vec![0u8; 12];
    mvhd.extend_from_slice(&1000u32.to_be_bytes());
    mvhd.extend_from_slice(&2500u32.to_be_bytes());
    mvhd.extend_from_slice(&[0u8; 80]);
    let mut out = bx(b"ftyp", b"isom\0\0\0\0isomiso2");
    out.extend(bx(b"moov", &bx(b"mvhd", &mvhd)));
    out.extend(bx(b"mdat", &[0u8; 16]));
    out
}

/// The probe half of every stand-in. `{extra}` runs first on EVERY call, `{version}` is the word after `9.9.9-`, `{filters}` is the `-filters` listing's body.
const PROBE: &str = r#"#!/bin/sh
{extra}
case "$*" in
*-version*) echo "ffmpeg version 9.9.9-{version} Copyright (c) the stub authors"; exit 0;;
*-demuxers*) printf 'File formats:\n D. = Demuxing supported\n ---\n D  mov,mp4,m4a,3gp,3g2,mj2 Description of mov\n D  wav                Description of wav\n'; exit 0;;
*-muxers*) printf 'File formats:\n .E = Muxing supported\n ---\n  E mp4                Description of mp4\n  E webm               Description of webm\n'; exit 0;;
*-decoders*) printf 'Decoders:\n V..... = Video\n ---\n A....D aac                Description of aac\n A....D pcm_s16le          Description of pcm_s16le\n'; exit 0;;
*-encoders*) printf 'Encoders:\n V..... = Video\n ---\n A....D aac                Description of aac\n'; exit 0;;
*-filters*) printf 'Filters:\n  T.. = Timeline support\n  A = Audio input/output\n{filters}'; exit 0;;
esac
for last; do :; done
dst=${last#file:}
"#;

const LOUDNORM_LINE: &str = " ... loudnorm           A->A       Description of loudnorm\\n";

struct Root {
    path: PathBuf,
}

impl Root {
    fn new(tag: &str) -> Root {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
        let path = std::env::temp_dir().join(format!("iris-cut-norm-{tag}-{}-{nanos:08x}", std::process::id()));
        for d in ["home", "tmp", "config/iris/profiles", "state", "data", "artifacts", "w", "bin"] {
            std::fs::create_dir_all(path.join(d)).unwrap();
        }
        let root = Root { path: std::fs::canonicalize(&path).unwrap() };
        std::fs::set_permissions(root.p("artifacts"), std::fs::Permissions::from_mode(0o700)).unwrap();
        let (take, sidecar) = take_fixture();
        std::fs::write(root.p("w/take.mp4"), take).unwrap();
        std::fs::write(root.p("w/take.mp4.json"), pyrepr::dumps(&sidecar)).unwrap();
        // a browser that answers `--version` and nothing else: the pass is the stand-in's own named failure, after the normalise
        std::fs::write(root.p("chrome"), "#!/bin/sh\necho 'Chrome 1.0'\n").unwrap();
        std::fs::set_permissions(root.p("chrome"), std::fs::Permissions::from_mode(0o755)).unwrap();
        settle(&root.p("chrome"));
        let (wav, norm) = audio_fixture();
        std::fs::write(root.p("orig.wav"), &wav).unwrap();
        std::fs::write(root.p("w/ok.wav"), &wav).unwrap();
        std::fs::write(root.p("norm.mp4"), norm).unwrap();
        std::fs::write(root.p("silent.mp4"), silent_mp4()).unwrap();
        // the caller's audio with one more sample's worth of silence: a different file the same door accepts
        let mut other = wav.clone();
        other.extend_from_slice(&[0, 0]);
        std::fs::write(root.p("other.wav"), other).unwrap();
        root
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.path.join(rel)
    }

    fn s(&self, rel: &str) -> String {
        self.p(rel).to_string_lossy().into_owned()
    }

    /// A stand-in at `bin/ffmpeg`: the probe half, then `body` for a use. `{norm}` is the normalised m4a, `{silent}` an mp4 with no audio, `{root}` the root.
    fn stub(&self, filters: &str, extra: &str, body: &str) -> PathBuf {
        self.stub_at("bin/ffmpeg", filters, extra, body)
    }

    fn stub_at(&self, rel: &str, filters: &str, extra: &str, body: &str) -> PathBuf {
        let path = self.p(rel);
        let script = format!("{}{body}\n", PROBE.replace("{extra}", extra).replace("{version}", "stub").replace("{filters}", filters));
        let script = script.replace("{norm}", &self.s("norm.mp4")).replace("{silent}", &self.s("silent.mp4")).replace("{root}", &self.s(""));
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        settle(&path);
        path
    }

    fn capable_at(&self, rel: &str, body: &str) -> PathBuf {
        self.stub_at(rel, LOUDNORM_LINE, "", body)
    }

    fn capable(&self, body: &str) -> PathBuf {
        self.stub(LOUDNORM_LINE, "", body)
    }

    fn command(&self, bin: &Path, ffmpeg: &Path) -> Command {
        let mut cmd = Command::new(bin);
        cmd.current_dir(self.p("w"))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.p("home"))
            .env("TMPDIR", self.p("tmp"))
            .env("XDG_CONFIG_HOME", self.p("config"))
            .env("XDG_STATE_HOME", self.p("state"))
            .env("XDG_DATA_HOME", self.p("data"))
            .env("IRIS_SESSIONS", self.p("state/sessions.json"))
            .env("IRIS_STATE", self.p("state/servers.json"))
            .env("IRIS_ARTIFACT_ROOT", self.p("artifacts"))
            .env("IRIS_CHROME", self.p("chrome"))
            .env("IRIS_FFMPEG", ffmpeg)
            .env("PYTHONDONTWRITEBYTECODE", "1");
        cmd
    }

    fn listing(&self) -> Vec<String> {
        fn walk(dir: &Path, out: &mut Vec<String>, root: &Path) {
            let Ok(rd) = std::fs::read_dir(dir) else { return };
            for e in rd.flatten() {
                out.push(e.path().strip_prefix(root).unwrap().to_string_lossy().into_owned());
                if e.file_type().is_ok_and(|t| t.is_dir()) {
                    walk(&e.path(), out, root);
                }
            }
        }
        let mut out = Vec::new();
        walk(&self.path, &mut out, &self.path);
        out.retain(|n| n != "impl.log" && !n.starts_with("m-") && !n.starts_with("calls") && !n.starts_with("state/slots"));
        out.sort();
        out
    }

    fn dir_listing(&self, rel: &str) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.p(rel)).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// A script written a moment ago can be `ETXTBSY` for the few milliseconds another test thread's fork holds its write descriptor: wait until it can be started.
fn settle(path: &Path) {
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        match Command::new(path).arg("-version").output() {
            Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) && Instant::now() < end => std::thread::sleep(Duration::from_millis(10)),
            Err(e) => panic!("the stand-in does not start: {e}"),
            Ok(_) => return,
        }
    }
}

fn json(o: &Output) -> Value {
    pyjson::loads_text(&o.stdout).unwrap_or_else(|e| panic!("not JSON ({e:?}): {}", String::from_utf8_lossy(&o.stdout)))
}

fn field(v: &Value, key: &str) -> String {
    match v.get(key) {
        Some(Value::Str(s)) => s.clone(),
        other => format!("<{other:?}>"),
    }
}

fn cut_argv<'a>(out: &'a str, extra: &[&'a str]) -> Vec<&'a str> {
    let mut argv = vec!["cut", "take.mp4", "--aspect", "16:9", "--out", out, "--audio", "ok.wav", "--audio-normalize", "--json"];
    argv.extend_from_slice(extra);
    argv
}


#[test]
fn the_adapter_is_given_the_template_and_private_names() {
    let root = Root::new("argv");
    let log = root.p("calls");
    let stub = root.capable(&format!("printf '%s\\n' \"$@\" > '{0}.argv'\npwd > '{0}.cwd'\ncp '{{norm}}' \"$dst\"", log.display()));
    let out = root.s("artifacts/n.mp4");
    let o = root.command(&front(), &stub).env("IRIS_IMPL_LOG", root.p("impl.log")).args(cut_argv(&out, &[])).output().unwrap();
    let answer = json(&o);
    // the take is cut by a stand-in browser that cannot answer: the NORMALISE is what ran, and it worked
    assert_eq!((field(&answer, "state").as_str(), field(&answer, "reason").as_str()), ("unverified:cut-failed", "the browser could not be driven (BrowserError)"), "{answer:?}");
    let argv: Vec<String> = std::fs::read_to_string(root.p("calls.argv")).unwrap().lines().map(str::to_string).collect();
    let input = argv[argv.iter().position(|t| t == "-i").unwrap() + 1].clone();
    let private = Path::new(input.strip_prefix("file:").unwrap()).parent().unwrap().to_path_buf();
    assert!(private.starts_with(root.p("tmp")) && private.file_name().unwrap().to_string_lossy().starts_with("iris-ffmpeg-p"), "{input}");
    let template = ["-nostdin", "-hide_banner", "-loglevel", "error", "-nostats", "-n", "-filter_threads", "1", "-threads", "1", "-protocol_whitelist", "file", "-f", "wav", "-i"];
    assert_eq!(&argv[..template.len()], &template[..]);
    assert_eq!(argv[template.len()], format!("file:{}/source.bin", private.display()));
    assert_eq!(argv[template.len() + 1..template.len() + 11], ["-vn", "-sn", "-dn", "-map", "0:a:0", "-af", "loudnorm=I=-16:TP=-1.5:LRA=11", "-c:a", "aac", "-b:a"]);
    // the output is a private name in a private directory of its own, never the caller's, and not under the output directory
    let produced = argv.last().unwrap().strip_prefix("file:").unwrap().to_string();
    assert!(produced.ends_with("/result.mp4") && !produced.contains("ok.wav") && !produced.contains("n.mp4"), "{produced}");
    assert_eq!(std::fs::read_to_string(root.p("calls.cwd")).unwrap().trim(), private.to_string_lossy());
    assert_eq!(root.dir_listing("tmp"), Vec::<String>::new());
}

fn running(pid: u32) -> bool {
    // by identity, never by name: a zombie is not running
    iris_proc::snapshot::read(pid).is_some_and(|s| s.is_running())
}

#[test]
fn ctrl_c_during_a_hung_normalise_leaves_no_process_and_no_directory() {
    let root = Root::new("sigint");
    let stub = root.capable("echo $$ > '{root}/m-leader'\nsleep 600 &\necho $! > '{root}/m-grandchild'\nwait");
    let before = root.listing();
    let out = root.s("artifacts/n.mp4");
    let mut front_proc = root.command(&front(), &stub).args(cut_argv(&out, &[])).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let pid_of = |name: &str| std::fs::read_to_string(root.p(name)).ok().and_then(|t| t.trim().parse::<u32>().ok());
    let end = Instant::now() + Duration::from_secs(30);
    while (pid_of("m-leader").is_none() || pid_of("m-grandchild").is_none()) && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
    }
    let (leader, grandchild) = (pid_of("m-leader").expect("the child started"), pid_of("m-grandchild").expect("and its grandchild"));
    assert!(running(leader) && running(grandchild), "both are running while the front waits");
    // BOTH private directories exist while the child runs: the cut's own and the adapter's
    let names = root.dir_listing("tmp");
    assert!(names.iter().any(|n| n.starts_with("iris-cut-audio-p")) && names.iter().any(|n| n.starts_with("iris-ffmpeg-p")), "{names:?}");
    // the pid is the one this test spawned and still holds (unwaited, so it cannot have been reused)
    let sent = Command::new("kill").args(["-INT", &front_proc.id().to_string()]).status().expect("kill");
    assert!(sent.success());
    let status = front_proc.wait().unwrap();
    assert_eq!(status.signal(), Some(libc::SIGINT), "the front ends BY the interrupt, as the Python's KeyboardInterrupt does: {status:?}");
    let end = Instant::now() + Duration::from_secs(10);
    while (running(leader) || running(grandchild)) && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!running(leader) && !running(grandchild), "no process is left: leader {leader}, grandchild {grandchild}");
    assert_eq!(root.dir_listing("tmp"), Vec::<String>::new(), "neither private directory is left");
    assert_eq!(root.listing(), before, "nothing in the output directory either");
}

// ---------------------------------------------------------------------------------------------------------------------
// the comparison with the frozen Python, against its recorded answers
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn the_normalise_answers_are_native_and_the_frozen_pythons_own() {
    let _every = frozen_said::every("cut_normalize_native");
    let root = Root::new("diff");
    let out = root.s("artifacts/n.mp4");
    let reset = || {
        std::fs::copy(root.p("orig.wav"), root.p("w/ok.wav")).unwrap();
    };
    let nope = root.p("bin/nope");
    // each stand-in is its own file, so a case names the program it runs
    let incapable = root.stub_at("bin/incapable-ffmpeg", "", "", "cp '{norm}' \"$dst\"");
    let failing = root.capable_at("bin/failing-ffmpeg", "echo 'boom: the filter graph is wrong' >&2\nexit 3");
    let flood = root.capable_at("bin/flood-ffmpeg", "head -c 2000000 /dev/zero | tr '\\0' 'x' >&2\nsleep 5");
    let junk = root.capable_at("bin/junk-ffmpeg", "echo 'this is not an mp4' > \"$dst\"");
    let silent = root.capable_at("bin/silent-ffmpeg", "cp '{silent}' \"$dst\"");
    // the stand-in rewrites the caller's audio when it is PROBED, which is after the cut read it and before the adapter does
    let changing = root.stub_at("bin/changing-ffmpeg", LOUDNORM_LINE, "cp '{root}/other.wav' '{root}/w/ok.wav'", "cp '{norm}' \"$dst\"");
    let works = root.capable_at("bin/works-ffmpeg", "cp '{norm}' \"$dst\"");
    let cases: Vec<(&str, PathBuf, &str, &str)> = vec![
        ("absent", nope, "refused:ffmpeg-absent", "no usable ffmpeg"),
        ("incapable", incapable, "refused:ffmpeg-incapable", "cannot do `loudnorm`"),
        ("failing", failing, "unverified:ffmpeg-failed", "ffmpeg exited 3: boom: the filter graph is wrong"),
        ("log-flood", flood, "unverified:ffmpeg-failed", "bytes of log and was stopped"),
        ("junk-output", junk, "unverified:ffmpeg-output", "ffmpeg exited 0 but"),
        ("output-without-audio", silent, "refused:audio-format", "the normalised file: "),
        ("input-changed-between-the-reads", changing, "refused:audio", "the audio changed between the cut's read and the adapter's"),
        ("normalised-then-the-pass-fails", works, "unverified:cut-failed", "the browser could not be driven (BrowserError)"),
    ];
    let before = root.listing();
    for (name, ffmpeg, state, reason) in &cases {
        let (mine, theirs, stamp) = both(&root, ffmpeg, &cut_argv(&out, &[]), &reset);
        assert_eq!(text(&mine), text(&theirs), "{name}: the front and the frozen Python answered differently");
        assert_eq!(stamp, "rust\n", "{name}");
        assert_eq!(mine.status.code(), Some(1), "{name}");
        let answer = json(&mine);
        assert_eq!(field(&answer, "state"), *state, "{name}: {answer:?}");
        assert!(field(&answer, "reason").contains(reason), "{name}: {answer:?}");
        assert_eq!(answer.get("out"), Some(&Value::Null), "{name}");
        assert_eq!(root.dir_listing("tmp"), Vec::<String>::new(), "{name}: a private directory (iris-cut-audio-, iris-ffmpeg-, iris-cut-) was left");
        assert_eq!(root.dir_listing("artifacts"), Vec::<String>::new(), "{name}: the output directory is untouched");
        reset();
        assert_eq!(root.listing(), before, "{name}: nothing is left anywhere under the root");
    }
}
