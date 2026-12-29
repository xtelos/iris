//! `iris doctor` answered by Rust (P8-21): the write-free measurement, the no-browser and override notes, and (since P8-48 stage 3) `--media` answered by the media front,
//! which is the one `doctor` that LAUNCHES a browser (`doctor_media_native.rs`).
//!
//! THE MEASUREMENT (invariant I-10, the Rust half of `tests/test_doctor.py::TestTheProbeWritesNothing`): `iris_doctor` keeps its
//! `readOnlyHint` only because the call was measured to write nothing. Each case below runs the SHIPPED front binary with `HOME`,
//! `TMPDIR`, `XDG_CONFIG_HOME`, `XDG_STATE_HOME`, `XDG_DATA_HOME` and `IRIS_SESSIONS` pointed inside one empty private root, and
//! lists everything under that root before and after: no file, no directory, no changed byte, no changed mode. A mutation that makes
//! doctor create the state directory, a lock sidecar, the slot directory or the artifact root fails the first case.
//!
//! The frozen Python's own doctor answers (the browser fields on a root with only the installed browser, on `HOME=/`, with trailing slashes, with a non-UTF-8 directory name, and the tree left after
//! a reap) are RECORDED (`tests/data/frozen/doctor_native.json`, one run of the frozen tree at the cutover, the `iris/` tree `c1b1bc7e`, not `f22224b` (`frozen_said::PROVENANCE`), read through `frozen_said`); a missing recording FAILS the test.
#![cfg(unix)]

use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

mod support;

fn front() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_iris"))
}

struct Root {
    path: PathBuf,
}

impl Root {
    fn new(tag: &str) -> Root {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
        let path = std::env::temp_dir().join(format!("iris-doctor-{tag}-{}-{nanos:08x}", std::process::id()));
        for d in ["home", "tmp", "config", "state", "data"] {
            std::fs::create_dir_all(path.join(d)).unwrap();
        }
        Root { path }
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.path.join(rel)
    }

    /// Every entry under the root with its kind, size, mode and a checksum of its bytes.
    fn snapshot(&self) -> BTreeMap<String, String> {
        fn walk(base: &Path, at: &Path, out: &mut BTreeMap<String, String>) {
            if let Ok(rd) = std::fs::read_dir(at) {
                for e in rd.flatten() {
                    let p = e.path();
                    let m = std::fs::symlink_metadata(&p).unwrap();
                    let sum: u64 = if m.is_file() { without_the_boot_id(std::fs::read(&p).unwrap()).iter().fold(1469598103934665603u64, |h, b| (h ^ u64::from(*b)).wrapping_mul(1099511628211)) } else { 0 };
                    out.insert(p.strip_prefix(base).unwrap().to_string_lossy().into_owned(), describe(m.mode(), m.len(), m.is_dir(), m.is_file(), &creation_defaults(), sum));
                    if m.is_dir() {
                        walk(base, &p, out);
                    }
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(&self.path, &self.path, &mut out);
        out
    }

    fn doctor(&self, extra: &[(&str, &str)], args: &[&str]) -> Output {
        self.doctor_in(&front(), extra, args)
    }

    /// `doctor` run by `bin` (the shipped front, or the conformance build given a row-scoped table in `extra`).
    fn doctor_in(&self, bin: &Path, extra: &[(&str, &str)], args: &[&str]) -> Output {
        let mut cmd = Command::new(bin);
        cmd.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.p("home"))
            .env("TMPDIR", self.p("tmp"))
            .env("XDG_CONFIG_HOME", self.p("config"))
            .env("XDG_STATE_HOME", self.p("state"))
            .env("XDG_DATA_HOME", self.p("data"))
            .env("IRIS_SESSIONS", self.p("state/sessions.json"))
            .env("IRIS_STATE", self.p("state/servers.json"))
            .arg("doctor")
            .args(args);
        for (k, v) in extra {
            cmd.env(k, v);
        }
        cmd.output().expect("the front did not start")
    }
}

/// The permission bits a file and a directory get on THIS box when a process creates them and asks for nothing special: `0o666` and `0o777` less the umask.
struct Defaults {
    dir: u32,
    file: u32,
}

/// Made by creating one of each in a scratch directory and reading the modes back (an umask is not readable without a call the test has no crate for, and `/proc/self/status` is Linux only).
fn creation_defaults() -> Defaults {
    let probe = std::env::temp_dir().join(format!("iris-umask-probe-{}-{:?}", std::process::id(), std::thread::current().id()));
    let _ = std::fs::remove_dir_all(&probe);
    std::fs::create_dir(&probe).unwrap();
    let dir = std::fs::metadata(&probe).unwrap().mode() & 0o777;
    std::fs::write(probe.join("f"), b"").unwrap();
    let file = std::fs::metadata(probe.join("f")).unwrap().mode() & 0o777;
    let _ = std::fs::remove_dir_all(&probe);
    Defaults { dir, file }
}

/// One entry of the snapshot: its file type and special bits, its permission bits, its size and a checksum. THREE fields are normalised and nothing else, because the recording was made on a box
/// whose umask was 002 and whose directories were 4096 bytes (ext4), and a test must not depend on either:
/// * a directory's own size is `$DIRSIZE` (it is the file system's, 4096 on ext4, 40 on tmpfs);
/// * permission bits equal to what a creation gets under this run's umask are `$UMASKED` (`0o775` and `0o664` under 002, `0o755` and `0o644` under 022), for a directory and a regular file;
/// * the same for nothing else: a file made `0o600`, a directory that is not the default, a regular file's size, the type bits and the checksum are all compared as they are.
fn describe(mode: u32, len: u64, is_dir: bool, is_file: bool, defaults: &Defaults, sum: u64) -> String {
    let perm = mode & 0o777;
    let perm_text = if (is_dir && perm == defaults.dir) || (is_file && perm == defaults.file) { "$UMASKED".to_string() } else { format!("{perm:03o}") };
    let size_text = if is_dir { "$DIRSIZE".to_string() } else { len.to_string() };
    format!("{:o}{perm_text} {size_text} {sum}", mode >> 9)
}

/// A file's bytes with this box's boot id written `$BOOT`: a registry holds it, and the recorded tree of the frozen Python was made on another boot.
fn without_the_boot_id(bytes: Vec<u8>) -> Vec<u8> {
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap().trim().to_string();
    String::from_utf8_lossy(&bytes).replace(&boot, "$BOOT").into_bytes()
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn stub_browser(root: &Root) -> PathBuf {
    let path = root.p("stub-chrome");
    std::fs::write(&path, "#!/bin/sh\necho 'Google Chrome for Testing 9.9.9.9'\n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

mod frozen_said;

fn field(text: &str, key: &str) -> String {
    text.lines().find(|l| l.trim_start().starts_with(&format!("\"{key}\":"))).unwrap_or("<absent>").trim().to_string()
}

/// What the frozen Python's `doctor --json` answered on the root `lay_down_install` makes (RECORDED at the cutover, `tests/data/frozen/doctor_native.json`): its exit code and stdout.
fn python_doctor(root: &Root) -> (i32, String) {
    let said = frozen_said::said("doctor_native", &[("$ROOT", root.path.to_str().unwrap())]);
    (said.code.expect("an exit code"), said.stdout)
}

/// A registry the reaper drops a record from: the file `doctor` is allowed to change, by design, exactly as the Python's `cli.main` reap
/// changes it. The measurement here is that Rust leaves the SAME tree the frozen Python left: no extra file, no other change.
fn seed_dead_session(root: &Root) {
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap().trim().to_string();
    let record = "{\"pid\": 4194000, \"pgid\": 4194000, \"exe\": \"/x/chrome-headless-shell\", \"starttime\": 1, \"url\": \"http://localhost:1/\", \"user_data_dir\": \"/tmp/iris-session-gone\", \"artifact_dir\": \"/tmp/a\", \"opened_at\": 1.0, \"deadline\": 2.0, \"ttl\": 600, \"holder\": null}";
    std::fs::write(root.p("state/sessions.json"), format!("{{\"version\": 1, \"boot_id\": \"{boot}\", \"sessions\": {{\"s4194000\": {record}}}}}")).unwrap();
    std::fs::set_permissions(root.p("state/sessions.json"), std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// The Rust doctor and the frozen Python's recorded one name the same browser: the exit code and the six fields the Python's doctor prints about it.
fn assert_same_browser(rust: &Output, root: &Root, what: &str) {
    let (code, py) = python_doctor(root);
    let rs = json(rust);
    assert_eq!(rust.status.code(), Some(code), "{what}: exit\n{rs}");
    for key in ["chrome_shell", "chrome_shell_state", "chrome_version", "chrome_exit_status", "chrome_error", "ok"] {
        assert_eq!(field(&rs, key), field(&py, key), "{what}: {key}");
    }
}

fn json(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

/// A shipped build reads no checkout and ships no flow (2026-12-18), so doctor's three flows keys say there is no second place: every flow is a file in `flows_dir`.
#[test]
fn the_flows_keys_of_a_shipped_doctor_say_the_binary_ships_no_flow() {
    let root = Root::new("flows-keys");
    let out = root.doctor(&[], &["--json"]);
    let text = json(&out);
    assert!(text.contains("\"flows_fallback_dir\": null"), "{text}");
    assert!(text.contains("\"flows_in_checkout\": 0"), "{text}");
    assert!(text.contains("reads no checkout and ships no flows of its own") && text.contains("every flow is read from flows_dir") && !text.contains("\"flows_in_checkout_note\": null"), "{text}");
    assert!(!text.contains("iris-builtin") && !text.contains("built into the binary"), "{text}");
    // the same words in the human form
    let human = root.doctor(&[], &[]);
    let said = String::from_utf8_lossy(&human.stdout);
    assert!(said.contains("ships no flows of its own") && !said.contains("iris-builtin"), "{said}");
}

#[test]
fn doctor_writes_nothing_with_a_working_browser() {
    let root = Root::new("write-free");
    let stub = stub_browser(&root);
    let before = root.snapshot();
    let out = root.doctor(&[("IRIS_CHROME", stub.to_str().unwrap())], &["--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(json(&out).contains("\"chrome_shell_state\": \"ok\""), "{}", json(&out));
    assert_eq!(root.snapshot(), before, "doctor changed something under the private root");
}

#[test]
fn doctor_writes_nothing_with_no_browser_and_a_missing_state_directory() {
    let root = Root::new("write-free-none");
    // IRIS_SESSIONS names a file under a directory that does not exist yet: a writer would make it, doctor must not
    let missing = root.p("state/not-yet/sessions.json");
    let before = root.snapshot();
    let out = root.doctor(&[("IRIS_SESSIONS", missing.to_str().unwrap()), ("IRIS_CHROME", "/nonexistent")], &["--json"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(root.snapshot(), before);
    assert!(!root.p("state/not-yet").exists(), "doctor made the state directory");
    assert!(!root.p("state/slots").exists() && !root.p("state/artifacts").exists());
}

#[test]
fn doctor_writes_nothing_when_iris_sessions_is_an_empty_directory_and_leaves_corrupt_state_files_alone() {
    let root = Root::new("write-free-dir");
    std::fs::create_dir_all(root.p("state/sess-dir")).unwrap();
    std::fs::write(root.p("state/servers.json"), "{ not json").unwrap();
    let before = root.snapshot();
    let out = root.doctor(&[("IRIS_SESSIONS", root.p("state/sess-dir").to_str().unwrap()), ("IRIS_CHROME", "/nonexistent")], &["--json"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(root.snapshot(), before, "a state file doctor cannot read is never repaired, moved or deleted");
    assert!(json(&out).contains("\"servers_state_writable\""));
}

#[test]
fn doctor_writes_nothing_in_the_human_form_either() {
    let root = Root::new("write-free-human");
    let stub = stub_browser(&root);
    let before = root.snapshot();
    let out = root.doctor(&[("IRIS_CHROME", stub.to_str().unwrap())], &[]);
    assert_eq!(out.status.code(), Some(0));
    let text = json(&out);
    assert!(text.starts_with("chrome_shell     "), "{text}");
    assert_eq!(root.snapshot(), before);
}

#[test]
fn with_no_browser_doctor_names_iris_browser_install() {
    let root = Root::new("no-browser");
    let out = root.doctor(&[], &["--json"]);
    assert_eq!(out.status.code(), Some(1));
    let text = json(&out);
    assert!(text.contains("\"note\": \"chrome-headless-shell not installed; run: iris browser install\""), "{text}");
    assert!(text.contains("\"chrome_shell_state\": \"absent\"") && text.contains("\"chrome_shell\": null"), "{text}");
    assert!(!text.contains("playwright"), "the Playwright command is not what doctor says any more");
}

#[test]
fn with_iris_chrome_set_doctor_reports_the_override_and_never_replaces_it() {
    let root = Root::new("override");
    let out = root.doctor(&[("IRIS_CHROME", "/nonexistent/chrome")], &["--json"]);
    let text = json(&out);
    assert_eq!(out.status.code(), Some(1));
    assert!(text.contains("\"note\": \"IRIS_CHROME=/nonexistent/chrome, and iris cannot see anything there\""), "{text}");
    // a working override is the browser, reported by its path
    let stub = stub_browser(&root);
    let out = root.doctor(&[("IRIS_CHROME", stub.to_str().unwrap())], &["--json"]);
    let text = json(&out);
    assert!(text.contains(&format!("\"chrome_shell\": \"{}\"", stub.display())), "{text}");
    assert!(text.contains("\"chrome_version\": \"Google Chrome for Testing 9.9.9.9\""));
}

/// Lay down, by hand, exactly what `iris browser install` leaves (the receipt is the pin's own text with the pinned binary hash, so the tree is what `installed_binary` accepts: the control that makes the not-ready answer mean something).
fn lay_down_install(root: &Root) -> PathBuf {
    let build = iris_browser::pin::build_for(iris_browser::pin::Target { os: iris_browser::pin::Os::Linux, arch: iris_browser::pin::Arch::X64 }).unwrap();
    let dir = root.p("data/iris/browser").join(iris_browser::pin::CHROME_VERSION).join(build.platform);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("chrome-headless-shell"), "#!/bin/sh\necho 'Google Chrome for Testing 151.0.7922.34'\n").unwrap();
    std::fs::set_permissions(dir.join("chrome-headless-shell"), std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(dir.join("INSTALLED.json"), iris_browser::install::receipt_text(iris_browser::pin::CHROME_VERSION, build, build.binary_sha256.unwrap())).unwrap();
    dir
}

/// The row-scoped table that keeps ONE browser verb on the frozen Python (`verify=python`), so doctor and every verb speak for the Python's discovery (`Mode::PythonParity`): the conformance build is the
/// only one that reads it, and the shipped table has no Python entry since P8-48c.
const ONE_VERB_ON_PYTHON: (&str, &str) = ("IRIS_ROUTE_TABLE", "verify=python");

#[test]
fn the_browser_iris_browser_install_put_down_is_what_doctor_judges_now_that_no_verb_is_python() {
    // P8-48c stage 4 (P8-27's rule): the shipped table answers every flag of every browser verb, so doctor and the verbs look at the build `iris browser install` put down TOGETHER, and a tree that is there
    // and cannot be run (here: a stand-in whose hash is not the receipt's) is REFUSED BY NAME and never skipped for another browser
    let root = Root::new("installed");
    let dir = lay_down_install(&root);
    let out = root.doctor(&[], &["--json"]);
    let text = json(&out);
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(text.contains("\"chrome_shell\": null") && text.contains("\"ok\": false"), "{text}");
    assert!(text.contains(&format!("the installed browser {}", dir.join("chrome-headless-shell").display())) && text.contains("iris will not run it"), "{text}");
}

#[test]
fn the_browser_iris_browser_install_put_down_is_not_what_doctor_vouches_for_while_one_verb_is_python() {
    // `iris/paths.py` never looks in iris's data directory, so every verb still refuses no-browser on a box whose only browser is the installed one while ANY verb is the Python; a doctor that said
    // `ready` here would be the false green the verb is there to refuse (review, HIGH). The shipped table has no such verb, so the control is the conformance build with one named.
    let root = Root::new("installed-parity");
    let dir = lay_down_install(&root);
    let out = root.doctor_in(support::conformance_binary(), &[ONE_VERB_ON_PYTHON], &["--json"]);
    let text = json(&out);
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(text.contains("\"chrome_shell\": null") && text.contains("\"chrome_shell_state\": \"absent\"") && text.contains("\"ok\": false"), "{text}");
    assert!(text.contains("run: iris browser install"), "{text}");
    assert!(!text.contains(&dir.display().to_string()), "doctor must not name the installed browser: {text}");
}

#[test]
fn with_both_installs_doctor_probes_the_binary_the_verbs_will_run_not_the_pinned_one_while_one_verb_is_python() {
    let root = Root::new("both");
    let dir = lay_down_install(&root);
    let shell = root.p("home/.cache/ms-playwright/chromium_headless_shell-1234/chrome-headless-shell-linux64/chrome-headless-shell");
    std::fs::create_dir_all(shell.parent().unwrap()).unwrap();
    std::fs::write(&shell, "#!/bin/sh\necho 'Google Chrome for Testing 1.1.1.1'\n").unwrap();
    std::fs::set_permissions(&shell, std::fs::Permissions::from_mode(0o755)).unwrap();
    let text = json(&root.doctor_in(support::conformance_binary(), &[ONE_VERB_ON_PYTHON], &["--json"]));
    assert!(text.contains(&format!("\"chrome_shell\": \"{}\"", shell.display())), "{text}");
    assert!(text.contains("1.1.1.1") && !text.contains(&dir.display().to_string()), "{text}");
    // and with no verb on the Python (the shipped table) the installed build is the candidate: the tree that cannot be run is refused by name and Playwright's browser is not what is run instead
    let text = json(&root.doctor(&[], &["--json"]));
    assert!(text.contains("iris will not run it") && !text.contains("1.1.1.1") && text.contains("\"chrome_shell\": null"), "{text}");
}

#[test]
fn a_playwright_chromium_is_never_a_candidate_only_its_headless_shell_is() {
    let root = Root::new("playwright");
    let cache = root.p("home/.cache/ms-playwright");
    // the full chromium (the kind that hangs on this box) must not be found
    let full = cache.join("chromium-1234/chrome-linux/chrome");
    std::fs::create_dir_all(full.parent().unwrap()).unwrap();
    std::fs::write(&full, "#!/bin/sh\necho full\n").unwrap();
    std::fs::set_permissions(&full, std::fs::Permissions::from_mode(0o755)).unwrap();
    // and even a headless-shell-shaped file inside a directory that is not `chromium_headless_shell-*` is not read: the name of the
    // directory is part of what makes it the one kind of binary iris runs
    let lookalike = cache.join("chromium-1234/chrome-headless-shell-linux64/chrome-headless-shell");
    std::fs::create_dir_all(lookalike.parent().unwrap()).unwrap();
    std::fs::write(&lookalike, "#!/bin/sh\necho 'Google Chrome for Testing 6.6.6.6'\n").unwrap();
    std::fs::set_permissions(&lookalike, std::fs::Permissions::from_mode(0o755)).unwrap();
    let out = root.doctor(&[], &["--json"]);
    assert!(json(&out).contains("\"chrome_shell_state\": \"absent\""), "{}", json(&out));
    // its headless shell is, while Q-9 is open
    let shell = cache.join("chromium_headless_shell-1234/chrome-headless-shell-linux64/chrome-headless-shell");
    std::fs::create_dir_all(shell.parent().unwrap()).unwrap();
    std::fs::write(&shell, "#!/bin/sh\necho 'Google Chrome for Testing 1.1.1.1'\n").unwrap();
    std::fs::set_permissions(&shell, std::fs::Permissions::from_mode(0o755)).unwrap();
    let out = root.doctor(&[], &["--json"]);
    assert!(json(&out).contains("\"chrome_shell_state\": \"ok\""), "{}", json(&out));
    assert!(json(&out).contains("not hash-checked"), "doctor says what it did not check: {}", json(&out));
    // and one that another user could rewrite is not run at all: doctor names it and why
    std::fs::set_permissions(&shell, std::fs::Permissions::from_mode(0o757)).unwrap();
    let out = root.doctor(&[], &["--json"]);
    let text = json(&out);
    assert!(text.contains("\"chrome_shell_state\": \"absent\"") && text.contains("writable by everyone") && text.contains(&shell.display().to_string()), "{text}");
}

#[test]
fn doctor_with_media_is_answered_by_rust_and_is_the_media_report_not_the_plain_one() {
    // P8-48 stage 3: `--media` is native (it was the frozen Python's whole at P8-21, and this test said "Rust must not answer --media"). The claim that stays: it is the MEDIA report, with the Python's
    // four keys and none of the plain doctor's, answered and stamped by the front. With no browser nothing is launched (the full differential and the real browser are `doctor_media_native.rs`)
    let root = Root::new("media");
    let log = root.p("impl.log");
    let out = root.doctor(&[("IRIS_IMPL_LOG", log.to_str().unwrap()), ("IRIS_CHROME", "/nonexistent"), ("IRIS_FFMPEG", "/nonexistent/ffmpeg")], &["--media", "--json"]);
    let text = json(&out);
    assert!(!text.contains("\"chrome_shell_state\""), "the plain doctor's report is not the media report: {text}");
    for key in ["\"ok\": false", "\"browser\": {", "\"state\": \"absent\"", "\"webcodecs\": null", "\"ffmpeg\": {"] {
        assert!(text.contains(key), "{key} in {text}");
    }
    assert!(text.contains("run: iris browser install") && !text.contains("playwright"), "C-21: the hint names iris browser install: {text}");
    assert_eq!(out.status.code(), Some(1), "an unchecked browser is exit 1");
    assert_eq!(std::fs::read_to_string(&log).unwrap_or_default(), "rust\n", "the front answered it");
}

#[test]
fn a_native_doctor_is_stamped_rust() {
    let root = Root::new("stamp");
    let log = root.p("impl.log");
    let out = root.doctor(&[("IRIS_IMPL_LOG", log.to_str().unwrap()), ("IRIS_CHROME", "/nonexistent")], &["--json"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(std::fs::read_to_string(&log).unwrap(), "rust\n");
}

#[test]
fn doctor_writes_nothing_with_profile_files_present_valid_and_refused() {
    use std::os::unix::fs::DirBuilderExt;
    let root = Root::new("write-free-profiles");
    let dir = root.p("config/iris/profiles");
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir).unwrap();
    let put = |name: &str, body: &str| {
        std::fs::write(dir.join(name), body).unwrap();
        std::fs::set_permissions(dir.join(name), std::fs::Permissions::from_mode(0o600)).unwrap();
    };
    put("mine.json", "{\"format\": 1, \"name\": \"mine\", \"port\": 39291, \"routes\": [\"/\"], \"allow_hosts\": [\"cdn.example.com\"]}");
    put("demo-2.json", "{\"format\": 1, \"name\": \"demo-2\", \"port\": 5173, \"routes\": [\"/\"]}");
    put("broken.json", "{ not json");
    put("start.json", "{\"format\": 1, \"name\": \"start\", \"port\": 1, \"start\": \"x\"}");
    let before = root.snapshot();
    let out = root.doctor(&[("IRIS_CHROME", "/nonexistent")], &["--json"]);
    let text = json(&out);
    assert_eq!(out.status.code(), Some(1));
    assert!(text.contains("\"local_only\": [") && text.contains("mine") && text.contains("broken.json") && text.contains("start.json"), "{text}");
    assert_eq!(root.snapshot(), before, "doctor changed something while listing profile files");
}

// ---- discovery is the Python's expanduser and glob, exactly (review round 2, MED) ----

/// Run the Rust front's `doctor --json` on the private root with these environment overrides and this working directory. (The frozen Python's doctor was run beside it until the cutover and compared on
/// the browser fields; its answers on these roots are what the assertions of each test below state.)
fn pair(root: &Root, overrides: &[(&str, &str)], cwd: &Path) -> Output {
    let mut rs = Command::new(front());
    rs.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", root.p("home"))
        .env("TMPDIR", root.p("tmp"))
        .env("XDG_CONFIG_HOME", root.p("config"))
        .env("XDG_STATE_HOME", root.p("state"))
        .env("XDG_DATA_HOME", root.p("data"))
        .env("IRIS_SESSIONS", root.p("state/sessions.json"))
        .env("IRIS_STATE", root.p("state/servers.json"))
        .current_dir(cwd);
    for (k, v) in overrides {
        rs.env(k, v);
    }
    rs.args(["doctor", "--json"]);
    rs.output().expect("the front did not start")
}

fn stub(path: &Path, body: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn home_slash_and_an_empty_home_look_under_the_root_never_under_the_current_directory() {
    let _every = frozen_said::every("doctor_native");
    // `os.path.expanduser("~")` strips HOME's trailing slashes, so `/` and `` both give `/.cache/ms-playwright`. A Rust that joined the
    // empty string looked under the CURRENT directory and executed a browser planted there while the Python said absent.
    for (tag, home) in [("slash", "/"), ("empty", ""), ("slashes", "//")] {
        let root = Root::new(&format!("home-{tag}"));
        let cwd = root.p("cwd");
        let marker = root.p("EXECUTED");
        stub(
            &cwd.join(".cache/ms-playwright/chromium_headless_shell-1/chrome-headless-shell-linux64/chrome-headless-shell"),
            &format!("#!/bin/sh\ntouch {}\necho 'Google Chrome for Testing 6.6.6.6'\n", marker.display()),
        );
        let rust = pair(&root, &[("HOME", home), ("IRIS_CHROME", "")], &cwd);
        assert_same_browser(&rust, &root, &format!("HOME={home:?}"));
        assert!(!marker.exists(), "HOME={home:?}: doctor executed a binary found under the current directory");
        assert!(json(&rust).contains("\"chrome_shell_state\": \"absent\""), "HOME={home:?}: {}", json(&rust));
    }
}

#[test]
fn a_home_with_trailing_slashes_is_the_same_home() {
    let _every = frozen_said::every("doctor_native");
    let root = Root::new("home-trailing");
    let home = format!("{}///", root.p("home").display());
    stub(&root.p("home/.cache/ms-playwright/chromium_headless_shell-1/chrome-headless-shell-linux64/chrome-headless-shell"), "#!/bin/sh\necho 'Google Chrome for Testing 2.2.2.2'\n");
    let rust = pair(&root, &[("HOME", &home)], &root.path);
    assert_same_browser(&rust, &root, "HOME with trailing slashes");
    assert!(json(&rust).contains("2.2.2.2"), "{}", json(&rust));
}

#[test]
fn a_directory_name_that_is_not_utf8_is_a_candidate_and_sorts_as_the_python_sorts_it() {
    let _every = frozen_said::every("doctor_native");
    use std::os::unix::ffi::OsStrExt;
    let root = Root::new("non-utf8-dir");
    let cache = root.p("home/.cache/ms-playwright");
    stub(&cache.join("chromium_headless_shell-1/chrome-headless-shell-linux64/chrome-headless-shell"), "#!/bin/sh\necho 'Google Chrome for Testing 1.1.1.1'\n");
    // `\xff` is U+DCFF to the Python, which sorts above every character below U+E000, so this is the LAST hit
    let odd = cache.join(std::ffi::OsStr::from_bytes(b"chromium_headless_shell-\xff"));
    stub(&odd.join("chrome-headless-shell-linux64/chrome-headless-shell"), "#!/bin/sh\necho 'Google Chrome for Testing 9.9.9.9'\n");
    let rust = pair(&root, &[], &root.path);
    assert_same_browser(&rust, &root, "a non-UTF-8 directory name");
    assert!(json(&rust).contains("9.9.9.9"), "the non-UTF-8 directory is the one the Python picks: {}", json(&rust));
}

// ---------------------------------------------------------------------------------------------------------------------
// the comparisons with the frozen Python's doctor, against its recorded answers
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn on_a_root_with_only_the_installed_browser_rust_doctor_answers_what_the_frozen_python_doctor_answered_while_one_verb_is_python() {
    let _every = frozen_said::every("doctor_native");
    let root = Root::new("installed-vs-python");
    lay_down_install(&root);
    let (py_code, py) = python_doctor(&root);
    let rs = root.doctor_in(support::conformance_binary(), &[ONE_VERB_ON_PYTHON], &["--json"]);
    let rs_text = json(&rs);
    assert_eq!(rs.status.code(), Some(py_code));
    for key in ["chrome_shell", "chrome_shell_state", "chrome_version", "chrome_exit_status", "chrome_error", "ok"] {
        assert_eq!(field(&rs_text, key), field(&py, key), "{key}");
    }
    // the one listed difference (C-21): the install command in the note
    assert_eq!(field(&rs_text, "note").replace("iris browser install", "npx playwright install chromium"), field(&py, "note"));
}

#[test]
fn with_a_session_record_the_reaper_drops_doctor_leaves_the_tree_the_frozen_python_doctor_left() {
    let _every = frozen_said::every("doctor_native");
    let rs = Root::new("reap-rs");
    seed_dead_session(&rs);
    let out = rs.doctor(&[("IRIS_CHROME", "/nonexistent")], &["--json"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(json(&out).contains("\"sessions_open\": 0"), "the dead record is not listed");
    // compare the two trees BYTE FOR BYTE: every path, its mode, its size and a checksum of its contents (the registry's bytes included)
    let after_rs = rs.snapshot();
    let after_py = frozen_said::said("doctor_native", &[]).stdout;
    assert_eq!(format!("{after_rs:?}"), after_py, "Rust and the frozen Python's doctor must leave the same files, modes and bytes after reaping the same record");
    let after_rs: Vec<(&String, &String)> = after_rs.iter().collect();
    let names: Vec<&str> = after_rs.iter().map(|(k, _)| k.as_str()).collect();
    assert!(names.contains(&"state/sessions.json"));
}

// ---------------------------------------------------------------------------------------------------------------------
// the snapshot's three normalised fields, and the controls that nothing else is
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn the_snapshot_masks_a_directorys_size_and_the_umasks_bits_and_nothing_else() {
    let umask_002 = Defaults { dir: 0o775, file: 0o664 };
    let umask_022 = Defaults { dir: 0o755, file: 0o644 };
    // the recorded tree under umask 002, and the same tree on another box: one text
    assert_eq!(describe(0o40775, 4096, true, false, &umask_002, 0), "40$UMASKED $DIRSIZE 0");
    assert_eq!(describe(0o40755, 40, true, false, &umask_022, 0), "40$UMASKED $DIRSIZE 0");
    assert_eq!(describe(0o100664, 89, false, true, &umask_002, 7), "100$UMASKED 89 7");
    assert_eq!(describe(0o100644, 89, false, true, &umask_022, 7), "100$UMASKED 89 7");
    // CONTROLS: a field that is not one of the three still tells two entries apart
    assert_ne!(describe(0o100664, 89, false, true, &umask_002, 7), describe(0o100664, 90, false, true, &umask_002, 7), "a regular file's size is compared");
    assert_ne!(describe(0o100664, 89, false, true, &umask_002, 7), describe(0o100664, 89, false, true, &umask_002, 8), "the checksum is compared");
    assert_eq!(describe(0o100600, 89, false, true, &umask_002, 7), "100600 89 7", "a file that is not what a creation gets keeps its bits (a registry made 0600 is a difference)");
    assert_eq!(describe(0o40700, 4096, true, false, &umask_002, 0), "40700 $DIRSIZE 0", "so does a directory that is not the default");
    assert_ne!(describe(0o100664, 89, false, true, &umask_022, 7), "100$UMASKED 89 7", "0o664 under umask 022 is NOT the default there, so it is not masked");
    assert_ne!(describe(0o100664, 89, false, true, &umask_002, 7), describe(0o140664, 89, false, true, &umask_002, 7), "the type bits are compared");
    // the recorded text, held to the one the test builds from a real tree
    let dir = Root::new("snapshot-masks");
    std::fs::create_dir(dir.p("sub")).unwrap();
    std::fs::write(dir.p("sub/f"), b"abc").unwrap();
    std::fs::set_permissions(dir.p("sub/f"), std::fs::Permissions::from_mode(0o600)).unwrap();
    let snap = dir.snapshot();
    assert_eq!(snap["sub"], format!("40$UMASKED $DIRSIZE 0"));
    assert!(snap["sub/f"].starts_with("100600 3 "), "{}", snap["sub/f"]);
}
