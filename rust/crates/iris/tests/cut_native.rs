//! `iris cut` (P8-47 stage 2), the SHIPPED front binary run for real: every answer the cut gives before a browser exists is Rust's, equal to the frozen Python's, and a request that passes them all
//! is cut natively when it is an mp4 (stage 3), a GIF (stage 4, the conformance cases and `iris-media/tests/gif_pass_real.rs` hold the GIF pass itself) or an mp4 with the caller's `--audio` (stage 5, `cut_audio_ramp_real.rs` holds it), normalised or not (`--audio-normalize` is P8-48 stage 4's: `cut_normalize_native.rs` and `cut_normalize_real.rs` hold it); nothing of the verb is handed to the Python from argv.
//!
//! * `refusals_before_a_browser_are_native_and_the_pythons_own`: 73 requests (the GIF and audio flags, the take, the sidecar, the output, the audio file) run through the front and through the
//!   frozen `bin/iris` in ONE private root, stdout, stderr and exit code equal byte for byte, the front's `IRIS_IMPL_LOG` saying `rust` and nothing left on disk (a refusal writes nothing);
//! * the sidecar's nesting edge (989 containers load, 990 are `not readable JSON`, as the frozen `json.loads` under `iris cut`);
//! * `no_browser_*`: `refused:no-browser` in C-21's words (the one place the answer differs from the Python's, by decision), a binary that does not run, and the armed test clock (C-30), the last two
//!   equal to the Python's;
//! * `a_request_that_passes_every_check_is_cut_here_and_nothing_goes_whole_to_the_python`: a plain mp4 request is cut natively (stage 3: its own named failure with a stand-in browser, stamped `rust`, nothing left behind);
//!   a request with `--audio` is judged here and then cut here too (stage 5: the same named failure with a stand-in browser, stamped `rust`, the stand-in Python never asked); `--audio` with `--audio-normalize` is answered here as well (P8-48 stage 4:
//!   the take's own refusal when the take is missing, stamped `rust`, the stand-in Python never asked); a tree with no vendored encoder changes nothing (since the cutover the encoder is compiled in and re-hashed, so a `--gif` request goes on to the take).
//!
//! The frozen `bin/iris` is not run here: its answers are RECORDED (`tests/data/frozen/cut_native.json`, one run of the frozen tree at the cutover, the `iris/` tree `c1b1bc7e`, not `f22224b` (`frozen_said::PROVENANCE`), read through `frozen_said`), and a
//! recording that is missing, or a request it does not hold, FAILS the test.
#![cfg(unix)]

mod support;

mod frozen_said;

fn text(o: &Output) -> (String, String, Option<i32>) {
    (String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned(), o.status.code())
}

/// The request through the front (stamped), and what the frozen Python answered to it in the same private root (RECORDED at the cutover, `tests/data/frozen/cut_native.json`; its root is
/// `$ROOT`). Returns `(front, the Python's answer, the front's stamp)`.
fn both(root: &Root, argv: &[&str], chrome: &str) -> (Output, Output, String) {
    let log = root.p("impl.log");
    let _ = std::fs::remove_file(&log);
    let mine = root.command(&front(), chrome).env("IRIS_IMPL_LOG", &log).args(argv).output().expect("the front did not start");
    let theirs = frozen_said::output_of(&frozen_said::said("cut_native", &[("$ROOT", root.path.to_str().unwrap())]));
    (mine, theirs, std::fs::read_to_string(&log).unwrap_or_default())
}

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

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

/// The fixture: a 264-byte mp4 and its sidecar, which pass every check of `iris cut` before a browser.
fn fixture() -> (Vec<u8>, Value) {
    let doc = pyjson::loads_text(include_bytes!("data/cut-take-fixture.json")).expect("the fixture parses");
    (base64(doc.get("take_base64").and_then(Value::as_str).unwrap()), doc.get("sidecar").unwrap().clone())
}

struct Root {
    path: PathBuf,
}

impl Root {
    fn new(tag: &str) -> Root {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
        let path = std::env::temp_dir().join(format!("iris-cut-native-{tag}-{}-{nanos:08x}", std::process::id()));
        for d in ["home", "tmp", "config/iris/profiles", "state", "data", "artifacts", "w"] {
            std::fs::create_dir_all(path.join(d)).unwrap();
        }
        let root = Root { path: std::fs::canonicalize(&path).unwrap() };
        let (take, sidecar) = fixture();
        std::fs::write(root.p("w/take.mp4"), take).unwrap();
        std::fs::write(root.p("w/take.mp4.json"), pyrepr::dumps(&sidecar)).unwrap();
        root
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.path.join(rel)
    }

    fn command(&self, bin: &Path, chrome: &str) -> Command {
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
            .env("IRIS_CHROME", chrome)
            .env("PYTHONDONTWRITEBYTECODE", "1");
        cmd
    }

    /// Every path under the root (the fixture's files are there before and after a refusal; a refusal writes nothing).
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
        out.retain(|n| n != "impl.log");
        out.sort();
        out
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn json(o: &Output) -> Value {
    pyjson::loads_text(&o.stdout).unwrap_or_else(|e| panic!("not JSON ({e:?}): {}", String::from_utf8_lossy(&o.stdout)))
}

fn state_of(o: &Output) -> String {
    json(o).get("state").and_then(Value::as_str).unwrap_or_default().to_string()
}

/// A stand-in browser: a script that prints a version and exits 0 (what `--version` says of a working one), or whatever `body` makes of it.
fn fake_chrome(root: &Root, name: &str, body: &str) -> String {
    use std::os::unix::fs::PermissionsExt;
    let path = root.p(name);
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path.to_string_lossy().into_owned()
}



/// P8-48c stage 4 (D-21b): an environment this build cannot name as text is a NAMED refusal in the cut's shape, never a hand-over to the Python: an artifact root beside a relative `--out`
/// (`refused:out`, the door's own sentence), a working directory beside a relative take (`refused:take`) and a temporary directory under `--audio-normalize`
/// (`unverified:ffmpeg-failed`). The Python cuts in each case, so each is an intended difference (`non-utf8-path-is-refused-by-name`). Stamped `rust`, nothing written.
#[test]
fn an_environment_this_build_cannot_name_as_text_is_a_named_refusal_in_the_cuts_shape() {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let t = support::tree("cut-odd-env", &front());
    let root = Root::new("odd-env");
    let ok_chrome = fake_chrome(&root, "chrome", "echo 'Chrome 1.0'");
    let before = root.listing();
    let run = |cmd: &mut Command| {
        let _ = std::fs::remove_file(&t.log);
        let _ = std::fs::remove_file(&t.ran);
        let o = cmd.env("IRIS_IMPL_LOG", &t.log).env("SENTINEL_RAN", &t.ran).output().expect("the front did not start");
        (o, std::fs::read_to_string(&t.log).unwrap_or_default(), t.ran.exists())
    };
    // an artifact root the door cannot name, beside a relative output
    let odd_root = std::ffi::OsString::from_vec(b"/tmp/art-\xff".to_vec());
    let (o, stamp, ran) = run(root.command(&t.front, &ok_chrome).env("IRIS_ARTIFACT_ROOT", &odd_root).args(["cut", "take.mp4", "--aspect", "9:16", "--out", "o.mp4", "--json"]));
    assert_eq!((stamp.as_str(), ran, o.status.code(), state_of(&o).as_str()), ("rust\n", false, Some(1), "refused:out"), "{}", String::from_utf8_lossy(&o.stdout));
    assert_eq!(json(&o).get("reason").and_then(Value::as_str), Some("IRIS_ARTIFACT_ROOT is set to bytes that are not UTF-8, so iris cannot say where its artifacts live (fix or unset it)"));
    // a working directory that is not UTF-8, beside a relative take
    let odd_cwd = root.path.join(std::ffi::OsStr::from_bytes(b"odd-cwd-\xff"));
    std::fs::create_dir_all(&odd_cwd).unwrap();
    let (o, stamp, ran) = run(root.command(&t.front, &ok_chrome).current_dir(&odd_cwd).args(["cut", "take.mp4", "--aspect", "9:16", "--out", &root.p("artifacts/o.mp4").to_string_lossy(), "--json"]));
    assert_eq!((stamp.as_str(), ran, o.status.code(), state_of(&o).as_str()), ("rust\n", false, Some(1), "refused:take"), "{}", String::from_utf8_lossy(&o.stdout));
    assert!(json(&o).get("reason").and_then(Value::as_str).is_some_and(|r| r.contains("a working directory that is not UTF-8")), "{}", String::from_utf8_lossy(&o.stdout));
    // a temporary directory that is not UTF-8, under `--audio-normalize` (the one use of it before the browser): the state of a private directory that could not be made
    let mut wav = Vec::new();
    wav.extend_from_slice(b"RIFF\x24\x00\x00\x00WAVEfmt \x10\x00\x00\x00\x01\x00\x01\x00\x40\x1f\x00\x00\x80\x3e\x00\x00\x02\x00\x10\x00data\x00\x00\x00\x00");
    std::fs::write(root.p("w/ok.wav"), &wav).unwrap();
    let odd_tmp = std::ffi::OsString::from_vec(b"/tmp/odd-\xff".to_vec());
    let (o, stamp, ran) = run(root.command(&t.front, &ok_chrome).env("TMPDIR", &odd_tmp).args(["cut", "take.mp4", "--aspect", "1:1", "--out", &root.p("artifacts/o.mp4").to_string_lossy(), "--audio", "ok.wav", "--audio-normalize", "--json"]));
    assert_eq!((stamp.as_str(), ran, o.status.code(), state_of(&o).as_str()), ("rust\n", false, Some(1), "unverified:ffmpeg-failed"), "{}", String::from_utf8_lossy(&o.stdout));
    assert_eq!(json(&o).get("reason").and_then(Value::as_str), Some("iris could not make a private directory to work in (the environment variable TMPDIR is not UTF-8, so no temporary directory was chosen)"));
    let mut after = root.listing();
    after.retain(|n| !n.starts_with("odd-cwd-") && n != "w/ok.wav" && n != "chrome");
    let mut want = before.clone();
    want.retain(|n| n != "chrome");
    assert_eq!(after, want, "a refusal writes nothing");
}

#[test]
fn a_request_that_passes_every_check_is_cut_here_and_nothing_goes_whole_to_the_python() {
    let t = support::tree("cut-handover", &front());
    let root = Root::new("handover");
    // the stand-in Python is the one above this front (`support::tree`); the files and the browser are the root's
    let ok_chrome = fake_chrome(&root, "chrome", "echo 'Chrome 1.0'");
    let out = root.p("artifacts/cut.mp4").to_string_lossy().into_owned();
    let run = |argv: &[&str]| {
        let _ = std::fs::remove_file(&t.log);
        let _ = std::fs::remove_file(&t.ran);
        let mut cmd = root.command(&t.front, &ok_chrome);
        cmd.env("IRIS_IMPL_LOG", &t.log).env("SENTINEL_RAN", &t.ran).args(argv);
        let o = cmd.output().expect("the front did not start");
        (o, std::fs::read_to_string(&t.log).unwrap_or_default(), t.ran.exists())
    };
    // STAGE 3: a plain or drawn mp4 request that clears every check is CUT here, not handed over: the stand-in browser is launched (and cannot answer the pipe), so the answer is the pass's own
    // named failure, stamped `rust`, the stand-in Python never asked, and the cut's own profile directory is gone
    let argv = ["cut", "take.mp4", "--aspect", "9:16", "--out", &out, "--zoom-fit", "--trim-idle", "--json"];
    let (o, stamp, ran) = run(&argv);
    assert_eq!((stamp.as_str(), ran, o.status.code(), state_of(&o).as_str()), ("rust\n", false, Some(1), "unverified:cut-failed"), "{}", String::from_utf8_lossy(&o.stdout));
    assert_eq!(json(&o).get("reason").and_then(Value::as_str), Some("the browser could not be driven (BrowserError)"));
    let left: Vec<String> = std::fs::read_dir(root.p("tmp")).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("iris-cut")).collect();
    assert!(left.is_empty(), "a failed pass left {left:?}");
    assert!(!root.p("artifacts/cut.mp4").exists() && !root.p("artifacts/cut.mp4.json").exists(), "a failed pass writes nothing");
    // STAGE 5: `--audio` is judged here (a good wav beside it) and then CUT here too: the stand-in browser cannot answer the pipe, so the answer is the pass's own named failure, stamped `rust`,
    // the stand-in Python never asked and nothing left behind
    let mut wav = Vec::new();
    wav.extend_from_slice(b"RIFF\x24\x00\x00\x00WAVEfmt \x10\x00\x00\x00\x01\x00\x01\x00\x40\x1f\x00\x00\x80\x3e\x00\x00\x02\x00\x10\x00data\x00\x00\x00\x00");
    std::fs::write(root.p("w/ok.wav"), &wav).unwrap();
    let argv = ["cut", "take.mp4", "--aspect", "1:1", "--out", &out, "--audio", "ok.wav", "--audio-offset-ms", "40", "--zoom-fit", "--json"];
    let (o, stamp, ran) = run(&argv);
    assert_eq!((stamp.as_str(), ran, o.status.code(), state_of(&o).as_str()), ("rust\n", false, Some(1), "unverified:cut-failed"), "{}", String::from_utf8_lossy(&o.stdout));
    assert_eq!(json(&o).get("reason").and_then(Value::as_str), Some("the browser could not be driven (BrowserError)"));
    let left: Vec<String> = std::fs::read_dir(root.p("tmp")).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("iris-cut")).collect();
    assert!(left.is_empty(), "a failed audio pass left {left:?}");
    // `--audio` with `--audio-normalize` is answered HERE since P8-48 stage 4 (it went whole to the Python from argv at P8-47): the take does not exist, so the answer is the take's own refusal, stamped `rust`,
    // the stand-in Python never asked (`cut_normalize_native.rs` holds the normalise itself against the frozen `bin/iris`)
    let (o, stamp, ran) = run(&["cut", "nothing.mp4", "--aspect", "1:1", "--out", &out, "--audio", "ok.wav", "--audio-normalize", "--json"]);
    assert_eq!((stamp.as_str(), ran, o.status.code(), state_of(&o).as_str()), ("rust\n", false, Some(1), "refused:take"), "{}", String::from_utf8_lossy(&o.stdout));
    // the argv-only refusals still come first: normalise with a GIF is the GIF's refusal, native
    let (o, stamp, ran) = run(&["cut", "nothing.mp4", "--aspect", "1:1", "--out", "x.gif", "--gif", "--audio", "ok.wav", "--audio-normalize", "--json"]);
    assert_eq!((stamp.as_str(), ran, o.status.code(), state_of(&o).as_str()), ("rust\n", false, Some(1), "refused:gif-audio"));
    // CUTOVER: the shipped build reads no encoder from the tree it sits in (this tree holds none): it re-hashes the one compiled into it, which passes, and the request goes on to the take (it exists
    // here) and to the stand-in browser, which cannot answer the pipe. It is the pass's own named failure, never the encoder's refusal, and the stand-in Python is never asked
    let (o, stamp, ran) = run(&["cut", "take.mp4", "--aspect", "16:9", "--out", &root.p("artifacts/x.gif").to_string_lossy(), "--gif", "--json"]);
    assert_eq!((stamp.as_str(), ran, o.status.code(), state_of(&o).as_str()), ("rust\n", false, Some(1), "unverified:cut-failed"), "{}", String::from_utf8_lossy(&o.stdout));
    assert!(!json(&o).get("reason").and_then(Value::as_str).unwrap_or("").contains("vendored"), "{}", String::from_utf8_lossy(&o.stdout));
}

// ---------------------------------------------------------------------------------------------------------------------
// the comparisons with the frozen Python, against its recorded answers
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn refusals_before_a_browser_are_native_and_the_frozen_pythons_own() {
    let _every = frozen_said::every("cut_native");
    let root = Root::new("diff");
    let w = |n: &str| root.p(&format!("w/{n}")).to_string_lossy().into_owned();
    // files the cases name
    std::fs::write(root.p("w/not-audio.mp3"), b"this is a text file with an audio name").unwrap();
    std::fs::write(root.p("w/not-mp4.mp4"), b"this is not an mp4 at all").unwrap();
    std::fs::write(root.p("w/empty.mp4"), b"").unwrap();
    std::fs::write(root.p("w/-dash.mp4"), b"x").unwrap();
    std::fs::create_dir(root.p("w/dir.mp4")).unwrap();
    std::os::unix::fs::symlink(root.p("w/take.mp4"), root.p("w/link.mp4")).unwrap();
    std::fs::write(root.p("w/out.mp4"), b"already here").unwrap();
    std::fs::write(root.p("w/out2.mp4.json"), b"a sidecar already here").unwrap();
    std::fs::write(root.p("w/garbage.mp4"), b"\x00\x00\x00\x18ftypisom\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00").unwrap();
    std::fs::write(root.p("w/garbage.mp4.json"), b"{not json").unwrap();
    std::fs::write(root.p("w/list.mp4"), b"\x00\x00\x00\x18ftypisom\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00").unwrap();
    std::fs::write(root.p("w/list.mp4.json"), b"[1, 2]").unwrap();
    std::fs::write(root.p("w/bom.mp4"), b"\x00\x00\x00\x18ftypisom\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00").unwrap();
    std::fs::write(root.p("w/bom.mp4.json"), b"\xef\xbb\xbf{}").unwrap();
    std::fs::write(root.p("w/latin1.mp4"), b"\x00\x00\x00\x18ftypisom\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00").unwrap();
    std::fs::write(root.p("w/latin1.mp4.json"), b"{\"x\": \"\xe9\"}").unwrap();
    for (name, doc) in [("notrec", "unverified:encoder"), ("rec-other", "recording")] {
        let (take, mut sidecar) = fixture();
        std::fs::write(root.p(&format!("w/{name}.mp4")), take).unwrap();
        sidecar.insert("take", Value::dict(vec![("film_state".to_string(), Value::Str(doc.to_string()))]));
        std::fs::write(root.p(&format!("w/{name}.mp4.json")), pyrepr::dumps(&sidecar)).unwrap();
    }
    // a sidecar that says another hash for the film, a partial film, and a frame that is not the film's size
    let mutated = |name: &str, edit: &dyn Fn(&mut Value)| {
        let (take, mut sidecar) = fixture();
        edit(&mut sidecar);
        std::fs::write(root.p(&format!("w/{name}.mp4")), take).unwrap();
        std::fs::write(root.p(&format!("w/{name}.mp4.json")), pyrepr::dumps(&sidecar)).unwrap();
    };
    mutated("mismatch", &|s| {
        let mut f = s.get("file").cloned().unwrap();
        f.insert("sha256", Value::Str("0".repeat(64)));
        s.insert("file", f);
    });
    mutated("partial", &|s| {
        let mut f = s.get("file").cloned().unwrap();
        f.insert("partial", Value::Str("cut short".to_string()));
        s.insert("file", f);
    });
    mutated("nofilesha", &|s| {
        let mut f = s.get("file").cloned().unwrap();
        f.insert("sha256", Value::Int(7));
        s.insert("file", f);
    });
    mutated("notimeline", &|s| {
        s.remove("timeline");
    });
    mutated("badframe", &|s| {
        let mut t = s.get("timeline").cloned().unwrap();
        t.insert("frame", Value::dict(vec![("width".to_string(), Value::Int(640)), ("height".to_string(), Value::Int(256))]));
        s.insert("timeline", t);
    });
    mutated("noframe", &|s| {
        let mut t = s.get("timeline").cloned().unwrap();
        t.insert("frame", Value::Null);
        s.insert("timeline", t);
    });
    mutated("schema", &|s| {
        let mut t = s.get("timeline").cloned().unwrap();
        t.insert("version", Value::Int(99));
        s.insert("timeline", t);
    });
    mutated("tiny", &|s| {
        let mut t = s.get("timeline").cloned().unwrap();
        t.insert("frame", Value::dict(vec![("width".to_string(), Value::Int(16)), ("height".to_string(), Value::Int(16))]));
        s.insert("timeline", t);
    });
    let before = root.listing();
    let (t_owned, o_owned, g_owned, sidecar_owned) = (w("take.mp4"), root.p("artifacts/new.mp4").to_string_lossy().into_owned(), root.p("artifacts/new.gif").to_string_lossy().into_owned(), w("take.mp4.json"));
    let (t, o, g, sidecar_path) = (t_owned.as_str(), o_owned.as_str(), g_owned.as_str(), sidecar_owned.as_str());
    let cases: Vec<(&str, Vec<&str>)> = vec![
        ("gif-fps-15", vec!["cut", t, "--aspect", "16:9", "--out", g, "--gif", "--gif-fps", "15"]),
        ("gif-fps-0", vec!["cut", t, "--aspect", "16:9", "--out", g, "--gif", "--gif-fps", "0"]),
        ("gif-fps-bigint", vec!["cut", t, "--aspect", "16:9", "--out", g, "--gif", "--gif-fps", "99999999999999999999999"]),
        ("gif-fps-negative", vec!["cut", t, "--aspect", "16:9", "--out", g, "--gif", "--gif-fps", "-5"]),
        ("gif-width-100", vec!["cut", t, "--aspect", "16:9", "--out", g, "--gif", "--gif-width", "100"]),
        ("gif-width-801", vec!["cut", t, "--aspect", "16:9", "--out", g, "--gif", "--gif-width", "801"]),
        ("gif-width-bigint", vec!["cut", t, "--aspect", "16:9", "--out", g, "--gif", "--gif-width", "123456789012345678901234567890"]),
        ("gif-flags-without-gif", vec!["cut", t, "--aspect", "16:9", "--out", o, "--gif-fps", "10"]),
        ("gif-width-without-gif", vec!["cut", t, "--aspect", "16:9", "--out", o, "--gif-width", "300"]),
        ("gif-name-without-gif", vec!["cut", t, "--aspect", "16:9", "--out", g]),
        ("gif-name-upper-without-gif", vec!["cut", t, "--aspect", "16:9", "--out", "x.GIF"]),
        ("mp4-name-with-gif", vec!["cut", t, "--aspect", "16:9", "--out", o, "--gif"]),
        ("gif-with-audio", vec!["cut", t, "--aspect", "16:9", "--out", g, "--gif", "--audio", "a.wav"]),
        ("gif-with-offset", vec!["cut", t, "--aspect", "16:9", "--out", g, "--gif", "--audio-offset-ms", "5"]),
        ("gif-with-normalize", vec!["cut", t, "--aspect", "16:9", "--out", g, "--gif", "--audio-normalize"]),
        ("offset-without-audio", vec!["cut", t, "--aspect", "16:9", "--out", o, "--audio-offset-ms", "5"]),
        ("normalize-without-audio", vec!["cut", t, "--aspect", "16:9", "--out", o, "--audio-normalize"]),
        ("offset-too-big", vec!["cut", t, "--aspect", "16:9", "--out", o, "--audio", "a.wav", "--audio-offset-ms", "5000"]),
        ("offset-negative", vec!["cut", t, "--aspect", "16:9", "--out", o, "--audio", "a.wav", "--audio-offset-ms", "-1"]),
        ("offset-nan", vec!["cut", t, "--aspect", "16:9", "--out", o, "--audio", "a.wav", "--audio-offset-ms", "nan"]),
        ("offset-inf", vec!["cut", t, "--aspect", "16:9", "--out", o, "--audio", "a.wav", "--audio-offset-ms", "inf"]),
        ("offset-exponent", vec!["cut", t, "--aspect", "16:9", "--out", o, "--audio", "a.wav", "--audio-offset-ms", "1e3x"]),
        ("empty-out", vec!["cut", t, "--aspect", "16:9", "--out", ""]),
        ("take-missing", vec!["cut", "nothing.mp4", "--aspect", "16:9", "--out", o]),
        ("take-empty-name", vec!["cut", "", "--aspect", "16:9", "--out", o]),
        ("take-dash", vec!["cut", "-dash.mp4", "--aspect", "16:9", "--out", o]),
        ("take-dash-after-dashes", vec!["cut", "--aspect", "16:9", "--out", o, "--", "-dash.mp4"]),
        ("take-control-character", vec!["cut", "ta\u{7}ke.mp4", "--aspect", "16:9", "--out", o]),
        ("take-directory", vec!["cut", "dir.mp4", "--aspect", "16:9", "--out", o]),
        ("take-symlink", vec!["cut", "link.mp4", "--aspect", "16:9", "--out", o]),
        ("take-empty-file", vec!["cut", "empty.mp4", "--aspect", "16:9", "--out", o]),
        ("take-not-mp4", vec!["cut", "not-mp4.mp4", "--aspect", "16:9", "--out", o]),
        ("take-through-a-dotdot", vec!["cut", "dir.mp4/../not-mp4.mp4", "--aspect", "16:9", "--out", o]),
        ("sidecar-missing", vec!["cut", "garbage.mp4", "--aspect", "16:9", "--out", o, "--timeline", "nope.json"]),
        ("sidecar-garbage", vec!["cut", "garbage.mp4", "--aspect", "16:9", "--out", o]),
        ("sidecar-list", vec!["cut", "list.mp4", "--aspect", "16:9", "--out", o]),
        ("sidecar-bom", vec!["cut", "bom.mp4", "--aspect", "16:9", "--out", o]),
        ("sidecar-latin1", vec!["cut", "latin1.mp4", "--aspect", "16:9", "--out", o]),
        ("sidecar-is-a-directory", vec!["cut", "take.mp4", "--aspect", "16:9", "--out", o, "--timeline", "dir.mp4"]),
        ("sidecar-no-timeline", vec!["cut", "notimeline.mp4", "--aspect", "16:9", "--out", o]),
        ("sidecar-not-recorded", vec!["cut", "notrec.mp4", "--aspect", "16:9", "--out", o]),
        ("sidecar-says-recording", vec!["cut", "rec-other.mp4", "--aspect", "16:9", "--out", o]),
        ("sidecar-partial", vec!["cut", "partial.mp4", "--aspect", "16:9", "--out", o]),
        ("sidecar-no-film-hash", vec!["cut", "nofilesha.mp4", "--aspect", "16:9", "--out", o]),
        ("sidecar-schema", vec!["cut", "schema.mp4", "--aspect", "16:9", "--out", o]),
        ("take-mismatch", vec!["cut", "mismatch.mp4", "--aspect", "16:9", "--out", o]),
        ("frame-is-not-the-film", vec!["cut", "badframe.mp4", "--aspect", "16:9", "--out", o]),
        ("frame-null", vec!["cut", "noframe.mp4", "--aspect", "16:9", "--out", o]),
        ("film-too-small", vec!["cut", "tiny.mp4", "--aspect", "16:9", "--out", o]),
        ("film-too-small-square", vec!["cut", "tiny.mp4", "--aspect", "1:1", "--out", o]),
        ("out-exists", vec!["cut", t, "--aspect", "16:9", "--out", "out.mp4", "--outside-root"]),
        ("out-sidecar-exists", vec!["cut", t, "--aspect", "16:9", "--out", "out2.mp4", "--outside-root"]),
        ("out-is-the-take", vec!["cut", t, "--aspect", "16:9", "--out", t]),
        ("out-is-the-sidecar", vec!["cut", t, "--aspect", "16:9", "--out", sidecar_path]),
        ("out-outside-the-root", vec!["cut", t, "--aspect", "16:9", "--out", "/etc/iris-cut-test.mp4"]),
        ("out-with-a-dotdot", vec!["cut", t, "--aspect", "16:9", "--out", "../../outside.mp4"]),
        ("out-is-a-directory-name", vec!["cut", t, "--aspect", "16:9", "--out", "x/"]),
        ("audio-missing", vec!["cut", t, "--aspect", "16:9", "--out", o, "--audio", "nope.wav"]),
        ("audio-empty-name", vec!["cut", t, "--aspect", "16:9", "--out", o, "--audio", ""]),
        ("audio-dash", vec!["cut", t, "--aspect", "16:9", "--out", o, "--audio=-x.wav"]),
        ("audio-directory", vec!["cut", t, "--aspect", "16:9", "--out", o, "--audio", "dir.mp4"]),
        ("audio-symlink", vec!["cut", t, "--aspect", "16:9", "--out", o, "--audio", "link.mp4"]),
        ("audio-text-named-mp3", vec!["cut", t, "--aspect", "16:9", "--out", o, "--audio", "not-audio.mp3"]),
        ("audio-is-the-film", vec!["cut", t, "--aspect", "16:9", "--out", o, "--audio", "take.mp4"]),
        ("usage-no-aspect", vec!["cut", t, "--out", o]),
        ("usage-bad-aspect", vec!["cut", t, "--aspect", "4:3", "--out", o]),
        ("usage-bad-cursor", vec!["cut", t, "--aspect", "16:9", "--out", o, "--cursor-style", "star"]),
        ("usage-bad-offset-type", vec!["cut", t, "--aspect", "16:9", "--out", o, "--audio", "a.wav", "--audio-offset-ms", "soon"]),
        ("usage-bad-fps-type", vec!["cut", t, "--aspect", "16:9", "--out", g, "--gif", "--gif-fps", "ten"]),
        ("usage-no-take", vec!["cut", "--aspect", "16:9", "--out", o]),
        // the human form (no `--json`): one `key   value` line per key, and no `arm` (the stamp is the JSON form's)
        ("human-gif-fps", vec!["cut", t, "--aspect", "16:9", "--out", g, "--gif", "--gif-fps", "15"]),
        ("human-take-missing", vec!["cut", "nothing.mp4", "--aspect", "16:9", "--out", o]),
        ("human-out-exists", vec!["cut", t, "--aspect", "16:9", "--out", "out.mp4", "--outside-root"]),
    ];
    let mut native = 0;
    for (label, mut argv) in cases {
        if !label.starts_with("human-") {
            argv.push("--json");
        }
        let (mine, theirs, stamp) = both(&root, &argv, "/nonexistent");
        assert_eq!(text(&mine), text(&theirs), "{label}: the front's answer is not the frozen Python's\n{argv:?}");
        assert_eq!(root.listing(), before, "{label}: a refusal wrote something");
        assert_eq!(stamp, "rust\n", "{label}: the answer was not the Rust's own");
        if mine.status.code() == Some(1) && !label.starts_with("human-") {
            assert!(state_of(&mine).starts_with("refused:"), "{label}: {}", String::from_utf8_lossy(&mine.stdout));
            native += 1;
        }
        if label.starts_with("human-") {
            let said = String::from_utf8_lossy(&mine.stdout).into_owned();
            assert!(said.starts_with("state            refused:") && said.contains("\nevidence         False\n") && !said.contains("arm"), "{label}: {said}");
        }
    }
    assert!(native >= 55, "{native} refusals were compared");
}

#[test]
fn the_sidecar_is_read_to_the_depth_the_frozen_json_loads_read() {
    let _every = frozen_said::every("cut_native");
    let root = Root::new("depth");
    std::fs::copy(root.p("w/take.mp4"), root.p("w/deep.mp4")).unwrap();
    let t = root.p("w/deep.mp4").to_string_lossy().into_owned();
    let o = root.p("w/new.mp4").to_string_lossy().into_owned();
    let mut states = Vec::new();
    for depth in [988usize, 989, 990, 991] {
        // the object is one container, and the lists are the rest
        let doc = format!("{{\"x\": {}{}}}", "[".repeat(depth - 1), "]".repeat(depth - 1));
        std::fs::write(root.p("w/deep.mp4.json"), doc).unwrap();
        let (mine, theirs, stamp) = both(&root, &["cut", &t, "--aspect", "16:9", "--out", &o, "--json"], "/nonexistent");
        assert_eq!(text(&mine), text(&theirs), "depth {depth}");
        assert_eq!(stamp, "rust\n");
        states.push((depth, json(&mine).get("reason").and_then(Value::as_str).unwrap_or_default().to_string()));
    }
    assert!(states[0].1.starts_with("the sidecar carries no timeline") && states[1].1.starts_with("the sidecar carries no timeline"), "{states:?}");
    assert_eq!(states[2].1, "the sidecar is not readable JSON", "{states:?}");
    assert_eq!(states[3].1, "the sidecar is not readable JSON", "{states:?}");
}

#[test]
fn no_browser_is_c21s_wording_and_a_binary_that_does_not_run_is_the_frozen_pythons() {
    let _every = frozen_said::every("cut_native");
    let root = Root::new("nobrowser");
    let o = root.p("artifacts/new.mp4").to_string_lossy().into_owned();
    let argv = ["cut", "take.mp4", "--aspect", "16:9", "--out", &o, "--json"];
    // IRIS_CHROME names nothing: the state is the Python's, the sentence names what the override named (C-21: every native verb says it so)
    let (mine, theirs, stamp) = both(&root, &argv, "/nonexistent");
    assert_eq!((mine.status.code(), state_of(&mine), stamp.as_str()), (Some(1), "refused:no-browser".to_string(), "rust\n"));
    assert_eq!(state_of(&theirs), "refused:no-browser");
    assert_eq!(json(&mine).get("reason").and_then(Value::as_str), Some("chrome-headless-shell not installed: IRIS_CHROME=/nonexistent, and iris cannot see anything there"));
    assert_eq!(json(&theirs).get("reason").and_then(Value::as_str), Some("chrome-headless-shell is not installed (run: npx playwright install chromium)"), "the Python's sentence, which C-21 rewords");
    // every other key is the Python's
    let (mut a, mut b) = (json(&mine), json(&theirs));
    a.remove("reason");
    b.remove("reason");
    assert_eq!(a, b);
    // a binary that is there and does not run: the Python's own sentence, equal
    let broken = fake_chrome(&root, "broken-chrome", "echo 'error while loading shared libraries: libnss3.so' >&2; exit 127");
    let (mine, theirs, stamp) = both(&root, &argv, &broken);
    assert_eq!(text(&mine), text(&theirs));
    assert_eq!(stamp, "rust\n");
    assert_eq!(json(&mine).get("reason").and_then(Value::as_str), Some("chrome-headless-shell does not run (error while loading shared libraries: libnss3.so)"));
    // one that prints nothing and exits 0 is no browser iris can identify
    let silent = fake_chrome(&root, "silent-chrome", "exit 0");
    let (mine, theirs, _) = both(&root, &argv, &silent);
    assert_eq!(text(&mine), text(&theirs));
    assert_eq!(state_of(&mine), "refused:no-browser");
}

#[test]
fn the_armed_test_clock_refuses_by_its_own_name_before_the_probe_and_equalled_the_frozen_pythons() {
    let _every = frozen_said::every("cut_native");
    let root = Root::new("clock");
    let o = root.p("artifacts/new.mp4").to_string_lossy().into_owned();
    // a browser that would FAIL its probe: the clock is judged first (C-30), so the answer is the clock's, not "does not run"
    let broken = fake_chrome(&root, "broken-chrome", "exit 127");
    let argv = ["cut", "take.mp4", "--aspect", "16:9", "--out", &o, "--json"];
    let log = root.p("impl.log");
    let run = |bin: &Path| {
        let mut cmd = root.command(bin, &broken);
        // the seam arms only when every state location lies in ONE private directory (C-30): the root itself
        cmd.env("IRIS_TEST_CLOCK", "1700000000,0.001").env("IRIS_SESSIONS", root.p("sessions.json")).env("IRIS_STATE", root.p("servers.json")).env("IRIS_IMPL_LOG", &log).args(argv);
        cmd.output().unwrap()
    };
    let _ = std::fs::remove_file(&log);
    let mine = run(&front());
    let theirs = frozen_said::output_of(&frozen_said::said("cut_native", &[("$ROOT", root.path.to_str().unwrap())]));
    assert_eq!(text(&mine), text(&theirs));
    assert_eq!(state_of(&mine), "refused:test-clock");
    assert!(json(&mine).get("reason").and_then(Value::as_str).unwrap().starts_with("refused:test-clock: IRIS_TEST_CLOCK is armed in this process"));
    assert_eq!(std::fs::read_to_string(&log).unwrap(), "rust\n");
}
