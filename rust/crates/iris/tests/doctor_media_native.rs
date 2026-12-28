//! `iris doctor --media` (P8-48 stage 3), the SHIPPED front binary run for real, against the frozen `bin/iris` in ONE private root.
//!
//! * the report, JSON and human, with no browser and no ffmpeg, with no browser and a capable stand-in ffmpeg, with a stand-in browser that does not run (exit 127), with one that answers `--version`
//!   and cannot be driven, and with the REAL browser: stdout and exit code equal the Python's, the front's `IRIS_IMPL_LOG` says `rust`. The ONE difference is the install command the absent-browser
//!   sentence names (`iris browser install`, C-21 and D-6: the Python says `npx playwright install chromium`), so the Python's text is read with that clause swapped before it is compared, and a
//!   control says the clause is the only thing that moves;
//! * a full slot pool gives the pool's own state and starts no browser;
//! * D-20: the front launches the check's browser with the one blackhole rule (read from the argv a logging stand-in received), and the frozen Python launches it with none, so the control is live;
//! * nothing is left behind: no `iris-media-*` directory and the recorded browser is gone, after a normal run, a failed one and a ctrl-C in the middle of the launch (the front ends BY the interrupt).
//!
//! A page that never commits, an insecure document and a non-`file:` answer cannot be forced through a shipped front (no seam reaches it): they are held by
//! `iris-media/tests/doctor_media_real.rs` against the real browser. The frozen `bin/iris` is not run here: its answers are RECORDED (`tests/data/frozen/doctor_media_native.json`, one run of the frozen tree at the cutover, the `iris/` tree `c1b1bc7e`, not `f22224b` (`frozen_said::PROVENANCE`), read through `frozen_said`),
//! and a recording that is missing, or a request it does not hold, FAILS the test.
//! **Without a browser the real-browser tests FAIL and never skip.**
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use iris_script::pyjson;
use iris_verdict::Value;


/// One real browser at a time in this binary: each is real time and the box has a small slot pool.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

mod frozen_said;

fn json(o: &Output) -> Value {
    pyjson::loads_text(&o.stdout).unwrap_or_else(|e| panic!("not JSON ({e:?}): {}", String::from_utf8_lossy(&o.stdout)))
}

/// The frozen Python's next recorded answer in this root (RECORDED at the cutover, `tests/data/frozen/doctor_media_native.json`; its root is `$ROOT`, a browser that is the box's own
/// pinned one `$CHROME`), as the `Output` its process gave.
fn said_output(root: &Root) -> Output {
    frozen_said::output_of(&frozen_said::said("doctor_media_native", &[("$ROOT", root.path.to_str().unwrap()), ("$CHROME", chrome().to_str().unwrap())]))
}

/// The request through the front (stamped), and what the frozen Python answered to it in the same root (recorded). Returns `(front, the Python's answer, the front's stamp)`.
fn both(root: &Root, chrome: &Path, ffmpeg: &Path, argv: &[&str]) -> (Output, Output, String) {
    let log = root.p("impl.log");
    let _ = std::fs::remove_file(&log);
    let mine = root.command(&front(), chrome, ffmpeg).env("IRIS_IMPL_LOG", &log).args(argv).output().expect("the front did not start");
    (mine, said_output(root), std::fs::read_to_string(&log).unwrap_or_default())
}

const PYTHON_HINT: &str = "run: npx playwright install chromium";
const RUST_HINT: &str = "run: iris browser install";

/// The three numbers of an ffmpeg's `identity` (device, inode, modification time) say which file the stand-in script is on THIS box and this run; the frozen Python's answer was recorded on another,
/// so they are masked on both sides. The size, the path and every other key stay exact.
fn mask_the_files_identity(text: &str) -> String {
    text.lines()
        .map(|l| match l.trim_start().split_once(": ") {
            Some((key, _)) if matches!(key, "\"dev\"" | "\"ino\"" | "\"mtime_ns\"") => format!("{}{key}: \"masked\"", &l[..l.len() - l.trim_start().len()]),
            _ => l.to_string(),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// What the front and the frozen Python's recorded answer must say alike: stdout (the Python's install clause swapped for the front's), stderr and the exit code.
fn assert_alike(label: &str, mine: &Output, theirs: &Output, stamp: &str) {
    assert_eq!(stamp, "rust\n", "{label}: the front answered");
    let swapped = stdout(theirs).replace(PYTHON_HINT, RUST_HINT);
    assert_eq!(mask_the_files_identity(&stdout(mine)), mask_the_files_identity(&swapped), "{label}: stdout");
    assert_eq!(String::from_utf8_lossy(&mine.stderr), String::from_utf8_lossy(&theirs.stderr), "{label}: stderr");
    assert_eq!(mine.status.code(), theirs.status.code(), "{label}: the exit code");
}

fn front() -> PathBuf {
    assert!(!iris_front::CONFORMANCE_BUILD, "these tests judge the shipped build: run `cargo test` without --features conformance");
    PathBuf::from(env!("CARGO_BIN_EXE_iris"))
}

fn chrome() -> PathBuf {
    if let Some(over) = std::env::var_os("IRIS_CHROME").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(over);
        assert!(p.exists(), "IRIS_CHROME names {} and nothing is there: a browser test never falls back to another binary", p.display());
        return p;
    }
    let cache = PathBuf::from(std::env::var_os("HOME").expect("HOME is not set")).join(".cache/ms-playwright");
    let mut hits: Vec<PathBuf> = std::fs::read_dir(&cache)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("chromium_headless_shell-")))
        .map(|p| p.join("chrome-headless-shell-linux64/chrome-headless-shell"))
        .filter(|p| p.exists())
        .collect();
    hits.sort();
    hits.pop().unwrap_or_else(|| panic!("no chrome-headless-shell under {}: install the pinned build (or set IRIS_CHROME); these tests never skip", cache.display()))
}

/// A capable stand-in ffmpeg: it answers `-version` and the five listings (the shape of `tests/test_ffmpeg.py`'s capable stub).
const FFMPEG: &str = r#"#!/bin/sh
case "$*" in
*-version*) echo "ffmpeg version 9.9.9-stub Copyright (c) the stub authors"; exit 0;;
*-demuxers*) printf 'File formats:\n D. = Demuxing supported\n ---\n D  mov,mp4,m4a,3gp,3g2,mj2 Description of mov\n D  wav                Description of wav\n'; exit 0;;
*-muxers*) printf 'File formats:\n .E = Muxing supported\n ---\n  E mp4                Description of mp4\n  E webm               Description of webm\n'; exit 0;;
*-decoders*) printf 'Decoders:\n V..... = Video\n ---\n A....D aac                Description of aac\n A....D pcm_s16le          Description of pcm_s16le\n'; exit 0;;
*-encoders*) printf 'Encoders:\n V..... = Video\n ---\n A....D aac                Description of aac\n'; exit 0;;
*-filters*) printf 'Filters:\n  T.. = Timeline support\n  A = Audio input/output\n ... loudnorm           A->A       Description of loudnorm\n'; exit 0;;
esac
exit 0
"#;

struct Root {
    path: PathBuf,
}

impl Root {
    fn new(tag: &str) -> Root {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
        let path = std::env::temp_dir().join(format!("iris-dmedia-{tag}-{}-{nanos:08x}", std::process::id()));
        for d in ["home", "tmp", "config/iris/profiles", "state", "data", "artifacts", "w", "bin"] {
            std::fs::create_dir_all(path.join(d)).unwrap();
        }
        Root { path: std::fs::canonicalize(&path).unwrap() }
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.path.join(rel)
    }

    /// An executable text file at `rel`, settled so it can be started.
    fn script(&self, rel: &str, body: &str) -> PathBuf {
        let path = self.p(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let end = Instant::now() + Duration::from_secs(10);
        loop {
            // a script written a moment ago can be `ETXTBSY` while another test thread's fork holds its write descriptor
            match Command::new(&path).arg("-version").stdout(Stdio::null()).stderr(Stdio::null()).status() {
                Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) && Instant::now() < end => std::thread::sleep(Duration::from_millis(10)),
                _ => return path,
            }
        }
    }

    fn ffmpeg(&self) -> PathBuf {
        self.script("bin/ffmpeg", FFMPEG)
    }

    /// `bin` run in this root with `chrome` as the browser and `ffmpeg` as the one `IRIS_FFMPEG` names.
    fn command(&self, bin: &Path, chrome: &Path, ffmpeg: &Path) -> Command {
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
            .env("IRIS_BROWSER_SLOTS", "2")
            .env("IRIS_CHROME", chrome)
            .env("IRIS_FFMPEG", ffmpeg)
            .env("PYTHONDONTWRITEBYTECODE", "1");
        cmd
    }

    fn tmp_listing(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.p("tmp")).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn running(pid: u32) -> bool {
    // by identity, never by name: a zombie is not running
    iris_proc::snapshot::read(pid).is_some_and(|s| s.is_running())
}

#[test]
fn the_browser_is_gone_after_a_run_and_ctrl_c_in_the_middle_of_the_launch_leaves_no_process_and_no_directory() {
    let _g = serial();
    let root = Root::new("sigint");
    let (chrome, ffmpeg) = (chrome(), root.ffmpeg());
    // a normal run first: the browser the front launched (its pid recorded by the stand-in, which then runs the real browser as the same process) is gone when the front is
    let pids = root.p("pids");
    let wrapper = root.script("bin/chrome-wrapper", &format!("#!/bin/sh\n[ \"$1\" = -version ] && exit 0\ncase \"$*\" in *--version*) exec '{}' \"$@\";; esac\necho $$ >> '{}'\nexec '{}' \"$@\"\n", chrome.display(), pids.display(), chrome.display()));
    let mine = root.command(&front(), &wrapper, &ffmpeg).args(["doctor", "--media", "--json"]).output().unwrap();
    assert_eq!(mine.status.code(), Some(0), "{}", stdout(&mine));
    let launched: Vec<u32> = std::fs::read_to_string(&pids).unwrap().lines().filter_map(|l| l.trim().parse().ok()).collect();
    assert_eq!(launched.len(), 1, "one browser was launched: {launched:?}");
    assert!(!running(launched[0]), "the browser is gone when the front is");
    assert_eq!(root.tmp_listing(), Vec::<String>::new());
    // then a ctrl-C while the launch is in flight: the stand-in records its pid and waits, so the front is blocked on the browser's first word
    let _ = std::fs::remove_file(&pids);
    let slow = root.script("bin/chrome-slow", &format!("#!/bin/sh\n[ \"$1\" = -version ] && exit 0\ncase \"$*\" in *--version*) exec '{}' \"$@\";; esac\necho $$ >> '{}'\nexec sleep 60\n", chrome.display(), pids.display()));
    let mut front_proc = root.command(&front(), &slow, &ffmpeg).args(["doctor", "--media", "--json"]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let end = Instant::now() + Duration::from_secs(30);
    while std::fs::read_to_string(&pids).map_or(true, |t| t.trim().is_empty()) && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
    }
    let hung: u32 = std::fs::read_to_string(&pids).expect("the stand-in started").trim().parse().unwrap();
    assert!(running(hung), "the stand-in runs while the front waits on it");
    assert!(root.tmp_listing().iter().any(|n| n.starts_with("iris-media-p")), "the profile directory exists while the check runs: {:?}", root.tmp_listing());
    // `iris-proc/tests/census.rs` allows a plain `libc::kill` only in `iris-os/src/linux/sys.rs`
    let sent = Command::new("kill").args(["-INT", &front_proc.id().to_string()]).status().expect("kill");
    assert!(sent.success());
    let status = front_proc.wait().unwrap();
    assert_eq!(status.signal(), Some(libc::SIGINT), "the front ends BY the interrupt, as the Python's KeyboardInterrupt does: {status:?}");
    let end = Instant::now() + Duration::from_secs(10);
    while running(hung) && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!running(hung), "the browser stand-in {hung} is gone");
    assert_eq!(root.tmp_listing(), Vec::<String>::new(), "the profile directory is removed on an interrupt");
}

// ---------------------------------------------------------------------------------------------------------------------
// the comparisons with the frozen Python, against its recorded answers
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn with_no_browser_and_no_ffmpeg_the_report_is_the_frozen_pythons_and_exits_1() {
    let _every = frozen_said::every("doctor_media_native");
    let root = Root::new("none");
    let (no_chrome, no_ffmpeg) = (Path::new("/nonexistent/chrome-headless-shell"), Path::new("/nonexistent/ffmpeg"));
    for argv in [&["doctor", "--media", "--json"][..], &["doctor", "--media"]] {
        let (mine, theirs, stamp) = both(&root, no_chrome, no_ffmpeg, argv);
        assert_alike(&format!("{argv:?}"), &mine, &theirs, &stamp);
        assert_eq!(mine.status.code(), Some(1), "an unchecked browser is exit 1");
    }
    let (mine, theirs, _) = both(&root, no_chrome, no_ffmpeg, &["doctor", "--media", "--json"]);
    let doc = json(&mine);
    assert_eq!(doc.get("ok"), Some(&Value::Bool(false)));
    assert_eq!(doc.get("browser").and_then(|b| b.get("state")).and_then(Value::as_str), Some("absent"));
    assert_eq!(doc.get("browser").and_then(|b| b.get("webcodecs")), Some(&Value::Null), "an unchecked claim is never false");
    assert_eq!(doc.get("ffmpeg").and_then(|f| f.get("state")).and_then(Value::as_str), Some("absent"));
    // the control: the clause IS the difference. Unswapped, the two texts differ at exactly that clause and nowhere else
    assert!(stdout(&mine).contains(RUST_HINT) && !stdout(&mine).contains("playwright"), "{}", stdout(&mine));
    assert!(stdout(&theirs).contains(PYTHON_HINT), "{}", stdout(&theirs));
    assert_ne!(stdout(&mine), stdout(&theirs));
    assert_eq!(root.tmp_listing(), Vec::<String>::new(), "no browser was launched, so nothing was made");
}

#[test]
fn with_no_browser_and_a_capable_ffmpeg_the_report_still_names_the_ffmpeg() {
    let _every = frozen_said::every("doctor_media_native");
    let root = Root::new("ffmpeg");
    let ffmpeg = root.ffmpeg();
    let no_chrome = Path::new("/nonexistent/chrome-headless-shell");
    for argv in [&["doctor", "--media", "--json"][..], &["doctor", "--media"]] {
        let (mine, theirs, stamp) = both(&root, no_chrome, &ffmpeg, argv);
        assert_alike(&format!("{argv:?}"), &mine, &theirs, &stamp);
        assert_eq!(mine.status.code(), Some(1));
    }
    let (mine, _, _) = both(&root, no_chrome, &ffmpeg, &["doctor", "--media", "--json"]);
    let ff = json(&mine).get("ffmpeg").cloned().unwrap();
    assert_eq!(ff.get("available"), Some(&Value::Bool(true)));
    assert_eq!(ff.get("version").and_then(Value::as_str), Some("9.9.9-stub"));
}

#[test]
fn a_stand_in_browser_that_does_not_run_is_will_not_run_never_absent() {
    let _every = frozen_said::every("doctor_media_native");
    let root = Root::new("exit127");
    let stand_in = root.script("bin/chrome-headless-shell", "#!/bin/sh\nexit 127\n");
    let ffmpeg = root.ffmpeg();
    for argv in [&["doctor", "--media", "--json"][..], &["doctor", "--media"]] {
        let (mine, theirs, stamp) = both(&root, &stand_in, &ffmpeg, argv);
        assert_alike(&format!("{argv:?}"), &mine, &theirs, &stamp);
        assert_eq!(mine.status.code(), Some(1));
    }
    let (mine, _, _) = both(&root, &stand_in, &ffmpeg, &["doctor", "--media", "--json"]);
    let b = json(&mine).get("browser").cloned().unwrap();
    assert_eq!(b.get("state").and_then(Value::as_str), Some("will-not-run"));
    assert_eq!(b.get("webcodecs"), Some(&Value::Null));
    assert_eq!(root.tmp_listing(), Vec::<String>::new());
}

#[test]
fn a_stand_in_browser_that_answers_its_version_and_cannot_be_driven_is_unchecked_and_leaves_nothing() {
    let _every = frozen_said::every("doctor_media_native");
    let root = Root::new("undriven");
    // it prints a version for `--version` and ends at once for any real launch: a browser that is there, runs, and says nothing on the pipe
    let stand_in = root.script("bin/chrome-headless-shell", "#!/bin/sh\ncase \"$*\" in *--version*) echo 'Stand-in Chrome 1.2.3'; exit 0;; esac\nexit 3\n");
    let ffmpeg = root.ffmpeg();
    let mine = root.command(&front(), &stand_in, &ffmpeg).args(["doctor", "--media", "--json"]).output().expect("the front did not start");
    let doc = json(&mine);
    let b = doc.get("browser").unwrap();
    assert_eq!(b.get("state").and_then(Value::as_str), Some("unchecked"), "{doc:?}");
    assert_eq!(b.get("error").and_then(Value::as_str), Some("the browser could not be driven (BrowserError: browser closed the pipe)"), "the cause is carried, as the Python carries it: {doc:?}");
    assert_eq!(b.get("chrome_version").and_then(Value::as_str), Some("Stand-in Chrome 1.2.3"), "the version the probe read is kept");
    for claim in ["secure_context", "webcodecs", "media_recorder_present", "video_encoder", "media_recorder"] {
        assert_eq!(b.get(claim), Some(&Value::Null), "{claim}");
    }
    assert_eq!((doc.get("ok"), mine.status.code()), (Some(&Value::Bool(false)), Some(1)));
    assert_eq!(root.tmp_listing(), Vec::<String>::new(), "the profile directory is removed on this path too");
    {
        let theirs = said_output(&root);
        let pb = json(&theirs).get("browser").cloned().unwrap();
        assert_eq!(pb.get("state"), b.get("state"), "the Python reads the same state");
        assert_eq!(pb.get("chrome_version"), b.get("chrome_version"));
        // THE ERROR TEXT, BOTH SIDES (P8-48 review, MED-2): the class and the message, in the report, in the note and in the human form
        assert_eq!(pb.get("error"), b.get("error"), "the two `error` strings are equal");
        assert_eq!(json(&theirs).get("note"), doc.get("note"), "and so are the notes");
        let (mine_human, theirs_human) = (root.command(&front(), &stand_in, &ffmpeg).args(["doctor", "--media"]).output().unwrap(), said_output(&root));
        let lines = |o: &Output| -> Vec<String> { stdout(o).lines().filter(|l| l.contains("why") || l.starts_with("note") || l.starts_with("browser")).map(str::to_string).collect() };
        assert_eq!(lines(&mine_human), lines(&theirs_human), "and so are the human lines");
        assert_eq!(theirs.status.code(), mine.status.code());
        assert_eq!(root.tmp_listing(), Vec::<String>::new());
    }
}

/// P8-48 review, LOW-1 item 3: a `TMPDIR` that is not UTF-8 (the directory is real) was answered by the front as `unprobed` and `unchecked (FileNotFoundError)`, where the Python makes its scratch directories
/// under it and answers `ok`; the front then handed it whole to the Python. P8-48c stage 4 (D-21b) REFUSES IT BY NAME instead, one line on stderr, exit 1, before the reap and before a browser or an
/// ffmpeg probe is started: stricter than the Python, and an intended difference (`conformance/ALLOWED-DIFFERENCES.md`, `non-utf8-path-is-refused-by-name`).
#[test]
fn a_temporary_directory_that_is_not_utf8_is_refused_by_name_and_starts_nothing() {
    let _every = frozen_said::every("doctor_media_native");
    use std::os::unix::ffi::OsStrExt;
    let root = Root::new("oddtmp");
    let odd = root.p("tmp").join(std::ffi::OsStr::from_bytes(b"odd\xff"));
    std::fs::create_dir_all(&odd).unwrap();
    let (chrome, ffmpeg) = (Path::new("/nonexistent/chrome-headless-shell"), root.ffmpeg());
    let before = root.tmp_listing();
    for argv in [&["doctor", "--media", "--json"][..], &["doctor", "--media"]] {
        let log = root.p("impl.log");
        let _ = std::fs::remove_file(&log);
        let mine = root.command(&front(), chrome, &ffmpeg).env("TMPDIR", &odd).env("IRIS_IMPL_LOG", &log).args(argv).output().expect("the front did not start");
        assert_eq!(std::fs::read_to_string(&log).unwrap_or_default(), "rust\n", "{argv:?}: the front answered");
        assert_eq!((stdout(&mine), mine.status.code()), (String::new(), Some(1)), "{argv:?}");
        let said = String::from_utf8_lossy(&mine.stderr).into_owned();
        assert_eq!(said, "iris: doctor --media: the environment variable TMPDIR is not UTF-8, so no temporary directory was chosen for the check; iris reads paths as text\n", "{argv:?}");
        assert_eq!(root.tmp_listing(), before, "{argv:?}: nothing was made under the temporary directory");
    }
    // the difference, held: the Python makes its scratch directories under that directory and the ffmpeg half answers `available: true` (it is the one place the answers differ)
    {
        let theirs = said_output(&root);
        assert_eq!(json(&theirs).get("ffmpeg").and_then(|f| f.get("available")), Some(&Value::Bool(true)));
    }
}

#[test]
fn with_the_real_browser_the_report_is_the_frozen_pythons_json_and_human() {
    let _every = frozen_said::every("doctor_media_native");
    let _g = serial();
    let root = Root::new("real");
    let (chrome, ffmpeg) = (chrome(), root.ffmpeg());
    for argv in [&["doctor", "--media", "--json"][..], &["doctor", "--media"]] {
        let (mine, theirs, stamp) = both(&root, &chrome, &ffmpeg, argv);
        assert_alike(&format!("{argv:?}"), &mine, &theirs, &stamp);
        assert_eq!(mine.status.code(), Some(0), "{}", stdout(&mine));
        assert_eq!(root.tmp_listing(), Vec::<String>::new(), "no profile directory is left behind");
    }
    let (mine, _, _) = both(&root, &chrome, &ffmpeg, &["doctor", "--media", "--json"]);
    let doc = json(&mine);
    let Some(Value::Dict(keys)) = Some(&doc) else { panic!() };
    assert_eq!(keys.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(), ["ok", "note", "browser", "ffmpeg"], "the Python's key order, and no `arm` stamp");
    let b = doc.get("browser").unwrap();
    assert_eq!((b.get("state").and_then(Value::as_str), b.get("webcodecs"), b.get("secure_context")), (Some("ok"), Some(&Value::Bool(true)), Some(&Value::Bool(true))));
    let human = stdout(&root.command(&front(), &chrome, &ffmpeg).args(["doctor", "--media"]).output().unwrap());
    for needle in ["webcodecs        yes (secure context: yes)", "VideoEncoder   avc1.640028", "MediaRecorder  video/webm;codecs=vp9", "ffmpeg           optional: 9.9.9-stub at "] {
        assert!(human.contains(needle), "{needle:?} in {human}");
    }
}

#[test]
fn a_full_slot_pool_gives_the_pools_own_state_and_starts_no_browser() {
    let _every = frozen_said::every("doctor_media_native");
    let _g = serial();
    let root = Root::new("pool");
    let (chrome, ffmpeg) = (chrome(), root.ffmpeg());
    // a browser that records every start, so "no browser was started" is read off what the front ran and not off a state word
    let wrapper = root.script("bin/chrome-wrapper", &format!("#!/bin/sh\n[ \"$1\" = -version ] && exit 0\nprintf '%s\\n' \"$*\" >> '{}'\nexec '{}' \"$@\"\n", root.p("launches.log").display(), chrome.display()));
    let held = iris_proc::slots::acquire(&iris_proc::slots::slot_dir(&root.p("state/sessions.json")), 1, Duration::from_secs(1)).expect("the test takes the one slot");
    let run = |bin: &Path| {
        root.command(bin, &wrapper, &ffmpeg).env("IRIS_BROWSER_SLOTS", "1").env("IRIS_BROWSER_SLOT_WAIT", "0.3").args(["doctor", "--media", "--json"]).output().expect("did not start")
    };
    let mine = run(&front());
    let doc = json(&mine);
    let b = doc.get("browser").unwrap();
    assert_eq!(b.get("state").and_then(Value::as_str), Some("refused:busy"), "the pool's own state: {doc:?}");
    assert!(b.get("error").and_then(Value::as_str).is_some_and(|e| e.starts_with("refused:busy")), "{doc:?}");
    assert_eq!(b.get("webcodecs"), Some(&Value::Null), "a refusal is not a claim that WebCodecs is absent");
    assert_eq!((doc.get("ok"), mine.status.code()), (Some(&Value::Bool(false)), Some(1)));
    let launches = std::fs::read_to_string(root.p("launches.log")).unwrap_or_default();
    assert_eq!(launches.lines().collect::<Vec<_>>(), ["--version"], "only the probe ran: no browser was launched while the pool was full");
    assert_eq!(root.tmp_listing(), Vec::<String>::new());
    {
        let theirs = said_output(&root);
        assert_eq!(json(&theirs).get("browser").and_then(|b| b.get("state")).and_then(Value::as_str), Some("refused:busy"), "the Python says the same state");
        assert_eq!(theirs.status.code(), Some(1));
    }
    drop(held);
}

#[test]
fn the_front_launches_the_check_browser_with_the_one_blackhole_rule_and_the_frozen_python_launched_it_with_none() {
    let _every = frozen_said::every("doctor_media_native");
    // D-20, the shipped front's own launch: the argv a logging stand-in received (a stand-in that then runs the real browser, so the check is the whole one)
    let _g = serial();
    let root = Root::new("d20");
    let (chrome, ffmpeg) = (chrome(), root.ffmpeg());
    let log = root.p("argv.log");
    let wrapper = root.script("bin/chrome-wrapper", &format!("#!/bin/sh\n[ \"$1\" = -version ] && exit 0\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> '{}'; done\nexec '{}' \"$@\"\n", log.display(), chrome.display()));
    let rules = |log: &Path| -> Vec<String> { std::fs::read_to_string(log).unwrap_or_default().lines().filter(|l| l.starts_with("--host-resolver-rules")).map(str::to_string).collect() };
    let mine = root.command(&front(), &wrapper, &ffmpeg).args(["doctor", "--media", "--json"]).output().unwrap();
    assert_eq!(mine.status.code(), Some(0), "{}", stdout(&mine));
    assert_eq!(json(&mine).get("browser").and_then(|b| b.get("state")).and_then(Value::as_str), Some("ok"));
    assert_eq!(rules(&log), ["--host-resolver-rules=MAP * ~NOTFOUND"], "the front's launch carries exactly the blackhole");
    let launch = std::fs::read_to_string(&log).unwrap();
    assert!(launch.lines().any(|l| l.starts_with("--remote-debugging-pipe")) && !launch.contains("--remote-debugging-port"), "no debugging port, a pipe: {launch}");
    {
        let _ = std::fs::remove_file(&log);
        let theirs = said_output(&root);
        std::fs::write(&log, frozen_said::said("doctor_media_native", &[]).stdout).unwrap(); // the argv log the frozen Python's launch left, recorded
        assert_eq!(theirs.status.code(), Some(0), "{}", stdout(&theirs));
        assert!(std::fs::read_to_string(&log).unwrap_or_default().lines().any(|l| l.starts_with("--remote-debugging-pipe")), "the control ran a launch");
        assert_eq!(rules(&log), Vec::<String>::new(), "the frozen Python launches it with no resolver rule, so the difference is real");
    }
    // the plain doctor (and so the MCP `iris_doctor`, which builds `doctor --json`) starts no browser: only the `--version` probe runs
    let _ = std::fs::remove_file(&log);
    let plain = root.command(&front(), &wrapper, &ffmpeg).args(["doctor", "--json"]).output().unwrap();
    assert!(json(&plain).get("chrome_shell_state").is_some(), "the plain doctor's own report");
    assert_eq!(std::fs::read_to_string(&log).unwrap().lines().collect::<Vec<_>>(), ["--version"], "the plain doctor launched nothing");
    assert_eq!(root.tmp_listing(), Vec::<String>::new());
}
