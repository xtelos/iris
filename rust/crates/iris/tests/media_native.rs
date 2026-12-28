//! `iris media remux` (P8-48 stage 2), the SHIPPED front binary run for real: every answer is Rust's, equal to the frozen Python's, and what is left behind is nothing.
//!
//! * `refusals_are_native_and_the_pythons_own`: a long list of requests (the input's names and kinds, the output's, the environment's `IRIS_FFMPEG`) run through the front and through the frozen
//!   `bin/iris` in ONE private root, stdout, stderr and exit code equal byte for byte, the front's `IRIS_IMPL_LOG` saying `rust`, and nothing left on disk (a refusal writes nothing);
//! * `a_name_that_is_a_url_a_protocol_or_a_pattern_is_an_ordinary_name`: `concat:a|b`, `file:x`, `%d.mp4`, `http://h/x` and others remux like any other name, through a stand-in ffmpeg, and the two
//!   sidecars equal key by key, order included (only the version and the time differ, by C-19);
//! * the argv the stand-in received, a write past the REAL cap (a sparse seek past 320 MiB), ctrl-C during a hung child, D-20, and a world-writable PATH entry that is skipped and never run.
//!
//! The frozen `bin/iris` is not run here: its answers are RECORDED (`tests/data/frozen/media_native.json`, one run of the frozen tree at the cutover, the `iris/` tree `c1b1bc7e`, not `f22224b` (`frozen_said::PROVENANCE`), read through `frozen_said`), and a
//! recording that is missing, or a request it does not hold, FAILS the test.
#![cfg(unix)]

use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use iris_script::pyjson;
use iris_verdict::Value;

fn front() -> PathBuf {
    assert!(!iris_front::CONFORMANCE_BUILD, "these tests judge the shipped build: run `cargo test` without --features conformance");
    PathBuf::from(env!("CARGO_BIN_EXE_iris"))
}

/// An mp4 the box-tree reader parses and gives a duration (`mvhd` 2.5 s).
mod frozen_said;

fn text(o: &Output) -> (String, String, Option<i32>) {
    (String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned(), o.status.code())
}

/// The request through the front (stamped), and what the frozen Python answered to it in the same private root (RECORDED at the cutover, `tests/data/frozen/media_native.json`; its root is
/// `$ROOT`). Returns `(front, the Python's answer, the front's stamp)`.
fn both(root: &Root, ffmpeg: &Path, argv: &[&str]) -> (Output, Output, String) {
    let log = root.p("impl.log");
    let _ = std::fs::remove_file(&log);
    let mine = root.command(&front(), ffmpeg).env("IRIS_IMPL_LOG", &log).args(argv).output().expect("the front did not start");
    let theirs = frozen_said::output_of(&frozen_said::said("media_native", &[("$ROOT", root.path.to_str().unwrap())]));
    (mine, theirs, std::fs::read_to_string(&log).unwrap_or_default())
}

fn good_mp4() -> Vec<u8> {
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

/// What the input of a remux needs to be: a regular file whose first bytes carry `ftyp`.
const INPUT: &[u8] = b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomiso2\x00\x00\x00\x00\x00\x00\x00\x00";

/// The probe half of every stand-in. `{extra}` runs first on EVERY call (a marker that says it was started), `{version}` is the word after `9.9.9-`.
const PROBE: &str = r#"#!/bin/sh
{extra}
case "$*" in
*-version*) echo "ffmpeg version 9.9.9-{version} Copyright (c) the stub authors"; exit 0;;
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

struct Root {
    path: PathBuf,
}

impl Root {
    fn new(tag: &str) -> Root {
        Root::new_in(&std::env::temp_dir(), tag)
    }

    fn new_clean(tag: &str) -> Root {
        let chain_is_clean = |dir: &Path| -> bool {
            let Ok(real) = std::fs::canonicalize(dir) else { return false };
            real.ancestors().all(|a| std::fs::metadata(a).map(|m| m.permissions().mode() & 0o002 == 0).unwrap_or(false))
        };
        let mut candidates: Vec<PathBuf> = vec![PathBuf::from(env!("CARGO_TARGET_TMPDIR"))];
        candidates.extend(std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from));
        candidates.extend(std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")));
        let base = candidates.iter().find(|c| chain_is_clean(c)).unwrap_or_else(|| panic!("no directory whose chain up to / is closed to everyone among {candidates:?}: this test never skips"));
        Root::new_in(base, tag)
    }

    fn new_in(base: &Path, tag: &str) -> Root {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
        let path = base.join(format!("iris-media-native-{tag}-{}-{nanos:08x}", std::process::id()));
        for d in ["home", "tmp", "config/iris/profiles", "state", "data", "artifacts", "w", "bin"] {
            std::fs::create_dir_all(path.join(d)).unwrap();
        }
        let root = Root { path: std::fs::canonicalize(&path).unwrap() };
        // a private artifact root: the first write into a group-readable one says so in its answer (a note that is said once), which is not what these cases compare
        std::fs::set_permissions(root.p("artifacts"), std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(root.p("good.mp4"), good_mp4()).unwrap();
        root
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.path.join(rel)
    }

    fn s(&self, rel: &str) -> String {
        self.p(rel).to_string_lossy().into_owned()
    }

    /// A capable stand-in at `rel` (relative to the root): `body` runs for a use. `{good}` is the tiny good mp4, `{root}` the root.
    fn stub_at(&self, rel: &str, version: &str, extra: &str, body: &str) -> PathBuf {
        let path = self.p(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let script = format!("{}{body}\n", PROBE.replace("{extra}", extra).replace("{version}", version));
        std::fs::write(&path, script.replace("{good}", &self.s("good.mp4")).replace("{root}", &self.s(""))).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        settle(&path);
        path
    }

    fn stub(&self, body: &str) -> PathBuf {
        self.stub_at("bin/ffmpeg", "stub", "", body)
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
            .env("IRIS_CHROME", "/nonexistent")
            .env("IRIS_FFMPEG", ffmpeg)
            .env("PYTHONDONTWRITEBYTECODE", "1");
        cmd
    }

    /// Every path under the root (a refusal writes nothing, and a run leaves no private directory).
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

    fn dir_listing(&self, rel: &str) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.p(rel)).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }

    fn assert_nothing_left_of_a_run(&self) {
        assert_eq!(self.dir_listing("tmp"), Vec::<String>::new(), "no private directory is left in the temporary directory");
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

/// P8-48c stage 4 (D-21b): what the frozen Python carries as bytes and this build reads as text is a NAMED refusal in the use's own shape, never a hand-over: a temporary-directory variable that is not
/// UTF-8 (`unverified:ffmpeg-failed`, the state of every private directory that could not be made), a working directory that is not UTF-8 beside a relative input (`refused:input`) and an artifact
/// root the door cannot name beside a relative output (`refused:out`, the door's own sentence). The Python makes the film in each case, so each is an intended difference
/// (`conformance/ALLOWED-DIFFERENCES.md`, `non-utf8-path-is-refused-by-name`); nothing is written and the stand-in ffmpeg is never run for a use.
#[test]
fn an_environment_this_build_cannot_name_as_text_is_a_named_refusal_and_writes_nothing() {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let root = Root::new("odd-env");
    let ran = root.p("ran.log");
    let stub = root.stub_at("bin/ffmpeg", "stub", &format!("echo run >> '{}'", ran.display()), "cp '{good}' \"$dst\"");
    std::fs::write(root.p("w/take.mp4"), good_mp4()).unwrap();
    let before = root.listing();
    let run = |cmd: &mut Command, log: &Path| {
        let _ = std::fs::remove_file(log);
        let o = cmd.env("IRIS_IMPL_LOG", log).output().expect("the front did not start");
        (o, std::fs::read_to_string(log).unwrap_or_default())
    };
    let log = root.p("impl.log");
    // a temporary directory that is not UTF-8: the same state a private directory that could not be made has, naming the variable
    let odd_tmp = std::ffi::OsString::from_vec(b"/tmp/odd-\xff".to_vec());
    let (o, stamp) = run(root.command(&front(), &stub).env("TMPDIR", &odd_tmp).args(["media", "remux", "--json", &root.s("w/take.mp4"), &root.s("artifacts/o.mp4")]), &log);
    let (res, code) = (json(&o), o.status.code());
    assert_eq!((stamp.as_str(), code, field(&res, "state").as_str()), ("rust\n", Some(1), "unverified:ffmpeg-failed"), "{}", String::from_utf8_lossy(&o.stdout));
    assert_eq!(field(&res, "reason"), "iris could not make a private directory to work in (the environment variable TMPDIR is not UTF-8, so no temporary directory was chosen)");
    // a working directory that is not UTF-8 beside a relative input
    let odd_cwd = root.path.join(std::ffi::OsStr::from_bytes(b"odd-cwd-\xff"));
    std::fs::create_dir_all(&odd_cwd).unwrap();
    let (o, stamp) = run(root.command(&front(), &stub).current_dir(&odd_cwd).args(["media", "remux", "--json", "take.mp4", &root.s("artifacts/o.mp4")]), &log);
    assert_eq!((stamp.as_str(), o.status.code(), field(&json(&o), "state").as_str()), ("rust\n", Some(1), "refused:input"), "{}", String::from_utf8_lossy(&o.stdout));
    assert!(field(&json(&o), "reason").contains("a working directory that is not UTF-8"), "{}", field(&json(&o), "reason"));
    // an artifact root the door cannot name beside a relative output: the door's own sentence
    let odd_root = std::ffi::OsString::from_vec(b"/tmp/art-\xff".to_vec());
    let (o, stamp) = run(root.command(&front(), &stub).env("IRIS_ARTIFACT_ROOT", &odd_root).args(["media", "remux", "--json", &root.s("w/take.mp4"), "o.mp4"]), &log);
    assert_eq!((stamp.as_str(), o.status.code(), field(&json(&o), "state").as_str()), ("rust\n", Some(1), "refused:out"), "{}", String::from_utf8_lossy(&o.stdout));
    assert_eq!(field(&json(&o), "reason"), "IRIS_ARTIFACT_ROOT is set to bytes that are not UTF-8, so iris cannot say where its artifacts live (fix or unset it)");
    // nothing written, no private directory left, and the stand-in ran only for its probe (the use itself never started)
    let mut after = root.listing();
    after.retain(|n| n != "ran.log" && n != "impl.log" && !n.starts_with("odd-cwd-"));
    assert_eq!(after, before.iter().filter(|n| *n != "ran.log" && *n != "impl.log").cloned().collect::<Vec<_>>());
    root.assert_nothing_left_of_a_run();
}


/// The key order of the sidecar a remux writes (the frozen `_run_use`'s), and of the block it names the tool in.
#[test]
fn a_remux_writes_the_sidecar_the_python_writes_key_for_key() {
    let root = Root::new("sidecar");
    let stub = root.stub("cp '{good}' \"$dst\"");
    std::fs::write(root.p("w/take.mp4"), INPUT).unwrap();
    let out = root.s("artifacts/o.mp4");
    let mine = root.command(&front(), &stub).args(["media", "remux", "--json", "take.mp4", &out]).output().unwrap();
    let answer = json(&mine);
    assert_eq!((mine.status.code(), field(&answer, "state").as_str()), (Some(0), "remuxed"), "{answer:?}");
    let keys = |v: &Value| match v {
        Value::Dict(items) => items.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>().join(","),
        other => format!("<{other:?}>"),
    };
    assert_eq!(keys(&answer), "state,reason,use,out,sidecar,bytes,input_sha256,output_sha256,post,movie_duration_s,evidence,arm");
    let doc = pyjson::loads_text(&std::fs::read(root.p("artifacts/o.mp4.json")).unwrap()).unwrap();
    assert_eq!(keys(&doc), "iris_version,kind,evidence,note,written_at_unix,derived_from,post,output");
    assert_eq!(keys(doc.get("derived_from").unwrap()), "sha256,bytes,name");
    assert_eq!(keys(doc.get("output").unwrap()), "sha256,bytes,movie_duration_s");
    let Some(Value::List(post)) = doc.get("post") else { panic!("{doc:?}") };
    assert_eq!(keys(&post[0]), "tool,version,version_line,binary,use,input_sha256,output_sha256,argv_shape,capability");
    assert_eq!(keys(post[0].get("capability").unwrap()), "decided_by,capabilities");
    assert_eq!(keys(post[0].get("capability").unwrap().get("capabilities").unwrap()), "remux,loudnorm,aac");
    assert_eq!((field(&post[0], "tool"), field(&post[0], "binary"), field(&post[0], "version")), ("ffmpeg".into(), "ffmpeg".into(), "9.9.9-stub".into()));
    assert_eq!(field(doc.get("derived_from").unwrap(), "name"), "take.mp4");
    assert_eq!(field(&answer, "sidecar"), root.s("artifacts/o.mp4.json"));
    assert_eq!(std::fs::metadata(root.p("artifacts/o.mp4")).unwrap().permissions().mode() & 0o777, 0o600);
    root.assert_nothing_left_of_a_run();
}

#[test]
fn the_child_is_given_the_template_and_private_names_through_the_shipped_binary() {
    let root = Root::new("argv");
    let log = root.p("calls");
    let stub = root.stub(&format!("printf '%s\\n' \"$@\" > '{0}.argv'\npwd > '{0}.cwd'\nenv | cut -d= -f1 | sort > '{0}.env'\ncp '{{good}}' \"$dst\"", log.display()));
    std::fs::write(root.p("w/a:b q.mp4"), INPUT).unwrap();
    let out = root.s("artifacts/o:u t.mp4");
    let mine = root.command(&front(), &stub).args(["media", "remux", "--json", "a:b q.mp4", &out]).output().unwrap();
    assert_eq!(field(&json(&mine), "state"), "remuxed", "{}", String::from_utf8_lossy(&mine.stdout));
    let argv: Vec<String> = std::fs::read_to_string(root.p("calls.argv")).unwrap().lines().map(str::to_string).collect();
    let input = argv[argv.iter().position(|t| t == "-i").unwrap() + 1].clone();
    let private = Path::new(input.strip_prefix("file:").unwrap()).parent().unwrap().to_path_buf();
    assert!(private.starts_with(root.p("tmp")) && private.file_name().unwrap().to_string_lossy().starts_with("iris-ffmpeg-p"), "{input}");
    let template = ["-nostdin", "-hide_banner", "-loglevel", "error", "-nostats", "-n", "-filter_threads", "1", "-threads", "1", "-protocol_whitelist", "file", "-f", "mp4", "-i"];
    assert_eq!(&argv[..template.len()], &template[..]);
    assert_eq!(argv[template.len()], format!("file:{}/source.bin", private.display()));
    assert_eq!(argv[template.len() + 1..template.len() + 7], ["-map", "0:v?", "-map", "0:a?", "-c", "copy"]);
    assert_eq!(argv.last().unwrap(), &format!("file:{}/result.mp4", private.display()));
    assert!(!argv.iter().any(|t| t == "-y" || t == "-fs" || t.contains("a:b") || t.contains("o:u")), "{argv:?}");
    assert_eq!(std::fs::read_to_string(root.p("calls.cwd")).unwrap().trim(), private.to_string_lossy());
    let env: Vec<String> = std::fs::read_to_string(root.p("calls.env")).unwrap().lines().map(str::to_string).filter(|n| !matches!(n.as_str(), "PWD" | "OLDPWD" | "_" | "SHLVL")).collect();
    assert_eq!(env, ["AV_LOG_FORCE_NOCOLOR", "HOME", "LC_ALL", "NO_COLOR", "PATH", "TMPDIR"], "nothing of the caller's environment reaches the child");
    root.assert_nothing_left_of_a_run();
}

#[test]
fn a_child_that_writes_past_the_cap_is_stopped_and_nothing_is_left() {
    // the cap is 256 MiB of input plus 64 MiB of slack, per file. A sparse write 384 MiB in costs no disk and is past it: the kernel sends SIGXFSZ, and `dd` is the leader so its death is the status
    let root = Root::new("cap");
    let stub = root.stub("exec dd if=/dev/zero of=\"$dst\" bs=1 count=1 seek=402653184 2>/dev/null");
    std::fs::write(root.p("w/take.mp4"), INPUT).unwrap();
    let before = root.listing();
    let log = root.p("impl.log");
    let mine = root.command(&front(), &stub).env("IRIS_IMPL_LOG", &log).args(["media", "remux", "--json", "take.mp4", "o.mp4"]).output().unwrap();
    let answer = json(&mine);
    assert_eq!((mine.status.code(), field(&answer, "state").as_str()), (Some(1), "unverified:ffmpeg-failed"), "{answer:?}");
    assert_eq!(field(&answer, "reason"), "ffmpeg exited -25: it said nothing; nothing was written");
    assert_eq!(std::fs::read_to_string(&log).unwrap(), "rust\n");
    assert_eq!(root.listing(), before, "the output directory and the temporary directory are as they were");
}

#[test]
fn ctrl_c_during_a_hung_child_leaves_no_process_and_no_directory() {
    let root = Root::new("sigint");
    let stub = root.stub("echo $$ > '{root}/leader'\nsleep 600 &\necho $! > '{root}/grandchild'\nwait");
    std::fs::write(root.p("w/take.mp4"), INPUT).unwrap();
    let before = root.listing();
    let mut front_proc = root.command(&front(), &stub).args(["media", "remux", "--json", "take.mp4", "o.mp4"]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let pid_of = |name: &str| std::fs::read_to_string(root.p(name)).ok().and_then(|t| t.trim().parse::<u32>().ok());
    let end = Instant::now() + Duration::from_secs(30);
    while (pid_of("leader").is_none() || pid_of("grandchild").is_none()) && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
    }
    let (leader, grandchild) = (pid_of("leader").expect("the child started"), pid_of("grandchild").expect("and its grandchild"));
    assert!(running(leader) && running(grandchild), "both are running while the front waits");
    // the private directory exists while the child runs, and is what the interrupt must remove
    assert!(root.dir_listing("tmp").iter().any(|n| n.starts_with("iris-ffmpeg-p")), "{:?}", root.dir_listing("tmp"));
    // the pid is the one this test spawned and still holds (unwaited, so it cannot have been reused); `iris-proc/tests/census.rs` allows a plain `libc::kill` only in `iris-os/src/linux/sys.rs`
    let sent = Command::new("kill").args(["-INT", &front_proc.id().to_string()]).status().expect("kill");
    assert!(sent.success());
    let status = front_proc.wait().unwrap();
    assert_eq!(status.signal(), Some(libc::SIGINT), "the front ends BY the interrupt, as the Python's KeyboardInterrupt does: {status:?}");
    let end = Instant::now() + Duration::from_secs(10);
    while (running(leader) || running(grandchild)) && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!running(leader) && !running(grandchild), "no process is left: leader {leader}, grandchild {grandchild}");
    let _ = std::fs::remove_file(root.p("leader"));
    let _ = std::fs::remove_file(root.p("grandchild"));
    assert_eq!(root.listing(), before, "no private directory and nothing in the output directory");
}

fn running(pid: u32) -> bool {
    // by identity, never by name: a zombie is not running
    iris_proc::snapshot::read(pid).is_some_and(|s| s.is_running())
}

/// An mp4 the box-tree reader parses (`mvhd` 2.5 s) whose `mdat` is `mib` MiB of zeros: a film big enough that writing and syncing it takes a while.
fn big_mp4(mib: usize) -> Vec<u8> {
    let mut out = good_mp4();
    let at = out.len() - 16 - 8;
    // the last box is `mdat` (8 bytes of header, 16 of payload): grow it
    out.truncate(at);
    let payload = mib * 1024 * 1024;
    out.extend_from_slice(&((8 + payload) as u32).to_be_bytes());
    out.extend_from_slice(b"mdat");
    out.resize(out.len() + payload, 0);
    out
}

/// MED-1 of the P8-48 review, and LOW-3 of its audit: a ctrl-C while the film is written (a temp file beside the target, then a `link(2)`) left `.iris-<hex>.tmp` in the caller's directory, a
/// full-size hidden file per interrupt, where the frozen Python's `finally` unlinks it. A 200 MiB film is written and synced for long enough that an interrupt sent as the temp appears lands
/// anywhere from the first byte to the move; whichever it is, the output directory holds no `.iris-*` afterwards, no process and no private directory is left, and the front ended BY the signal.
#[test]
fn ctrl_c_while_a_large_film_is_written_leaves_no_temp_file() {
    const RUNS: u64 = 12;
    let root = Root::new("bigwrite");
    std::fs::write(root.p("big.mp4"), big_mp4(200)).unwrap();
    let stub = root.stub("cp '{root}/big.mp4' \"$dst\"");
    std::fs::write(root.p("w/take.mp4"), INPUT).unwrap();
    let (mut interrupted, mut at_temp, mut published, mut finished) = (0, 0, 0, 0);
    let mut leaks: Vec<(u64, Vec<String>)> = Vec::new();
    for i in 0..RUNS {
        let out = root.s(&format!("artifacts/o{i}.mp4"));
        let mut proc = root.command(&front(), &stub).args(["media", "remux", "--json", "take.mp4", &out]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        let temp_in = |dir: &Path| std::fs::read_dir(dir).map(|rd| rd.flatten().any(|e| e.file_name().to_string_lossy().starts_with(".iris-"))).unwrap_or(false);
        let end = Instant::now() + Duration::from_secs(60);
        let mut seen = false;
        while Instant::now() < end && proc.try_wait().unwrap().is_none() {
            if temp_in(&root.p("artifacts")) {
                seen = true;
                break;
            }
            std::thread::sleep(Duration::from_micros(300));
        }
        at_temp += u64::from(seen);
        // a spread of delays, so the interrupt lands in the write, in the sync, and (rarely) after the move
        std::thread::sleep(Duration::from_millis(i * 8));
        if proc.try_wait().unwrap().is_none() {
            let sent = Command::new("kill").args(["-INT", &proc.id().to_string()]).status().expect("kill");
            assert!(sent.success());
        }
        let status = proc.wait().unwrap();
        interrupted += u64::from(status.signal() == Some(libc::SIGINT));
        let film = root.p(&format!("artifacts/o{i}.mp4")).exists();
        published += u64::from(film);
        // on a busy box the signal can arrive after the last byte: then the front ended well and its film is there
        finished += u64::from(status.success() && film);
        let left: Vec<String> = root.dir_listing("artifacts").into_iter().filter(|n| n.starts_with(".iris-")).collect();
        if !left.is_empty() {
            leaks.push((i, left));
        }
        for n in root.dir_listing("artifacts") {
            let _ = std::fs::remove_file(root.p(&format!("artifacts/{n}")));
        }
        assert_eq!(root.dir_listing("tmp"), Vec::<String>::new(), "run {i}: no private directory is left");
    }
    eprintln!("big write: {RUNS} runs, {at_temp} signalled with the temp in place, {interrupted} ended by SIGINT, {published} had published the film, {} left a temp: {leaks:?}", leaks.len());
    assert_eq!(interrupted + finished, RUNS, "a run ended neither by the interrupt nor with its film in place");
    assert!(interrupted >= RUNS / 2, "most runs are cut short by the interrupt (the film is big enough that it is still being written): {interrupted} of {RUNS}");
    assert!(leaks.is_empty(), "a temp file was left in the output directory: {leaks:?}");
}

// ---------------------------------------------------------------------------------------------------------------------
// the comparisons with the frozen Python, against its recorded answers
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn refusals_are_native_and_the_frozen_pythons_own() {
    let _every = frozen_said::every("media_native");
    let root = Root::new("diff");
    let stub = root.stub("cp '{good}' \"$dst\"");
    let w = |n: &str| root.s(&format!("w/{n}"));
    // the files the requests name
    std::fs::write(root.p("w/take.mp4"), INPUT).unwrap();
    std::fs::write(root.p("w/-dash.mp4"), INPUT).unwrap();
    std::fs::write(root.p("w/not-mp4.mp4"), b"this is a text file with an mp4 name").unwrap();
    std::fs::write(root.p("w/empty.mp4"), b"").unwrap();
    std::fs::create_dir(root.p("w/dir.mp4")).unwrap();
    std::os::unix::fs::symlink(root.p("w/take.mp4"), root.p("w/link.mp4")).unwrap();
    std::fs::hard_link(root.p("w/take.mp4"), root.p("w/hard.mp4")).unwrap();
    let fifo = std::ffi::CString::new(root.p("w/fifo.mp4").as_os_str().as_bytes()).unwrap();
    // SAFETY: `mkfifo` of a NUL-terminated path this test just built
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0, "mkfifo");
    std::fs::write(root.p("artifacts/exists.mp4"), b"already here").unwrap();
    std::fs::write(root.p("artifacts/side.mp4.json"), b"a sidecar already here").unwrap();
    std::os::unix::fs::symlink("/nonexistent/dangling", root.p("artifacts/dang.mp4.json")).unwrap();
    std::fs::write(root.p("w/ta\nke.mp4"), INPUT).unwrap();
    let before = root.listing();
    let (take, out) = (w("take.mp4"), root.s("artifacts/new.mp4"));
    let (take, out) = (take.as_str(), out.as_str());
    let cases: Vec<(&str, Vec<&str>)> = vec![
        ("missing", vec!["media", "remux", "nothing.mp4", out]),
        ("empty-name", vec!["media", "remux", "", out]),
        ("dash-x", vec!["media", "remux", "--", "-x", out]),
        ("dash-i", vec!["media", "remux", "--", "-i", out]),
        ("dash-existing", vec!["media", "remux", "--", "-dash.mp4", out]),
        ("dash-as-an-option-is-a-usage-error", vec!["media", "remux", "-x", out]),
        ("newline", vec!["media", "remux", "ta\nke.mp4", out]),
        ("delete-character", vec!["media", "remux", "ta\u{7f}ke.mp4", out]),
        ("directory", vec!["media", "remux", "dir.mp4", out]),
        ("symlink", vec!["media", "remux", "link.mp4", out]),
        ("fifo", vec!["media", "remux", "fifo.mp4", out]),
        ("empty-file", vec!["media", "remux", "empty.mp4", out]),
        ("text-file", vec!["media", "remux", "not-mp4.mp4", out]),
        ("through-a-dotdot", vec!["media", "remux", "dir.mp4/../not-mp4.mp4", out]),
        ("a-directory-in-the-way", vec!["media", "remux", "take.mp4/x", out]),
        ("empty-output", vec!["media", "remux", take, ""]),
        ("output-is-the-input", vec!["media", "remux", take, take, "--outside-root"]),
        ("output-is-a-hard-link-of-the-input", vec!["media", "remux", take, "hard.mp4", "--outside-root"]),
        ("output-exists", vec!["media", "remux", take, "exists.mp4"]),
        ("sidecar-exists", vec!["media", "remux", take, "side.mp4"]),
        ("sidecar-is-a-dangling-link", vec!["media", "remux", take, "dang.mp4"]),
        ("output-outside-the-root", vec!["media", "remux", take, "/etc/iris-remux-test.mp4"]),
        ("output-with-a-dotdot", vec!["media", "remux", take, "../../outside.mp4"]),
        ("output-is-a-directory-name", vec!["media", "remux", take, "x/"]),
        ("output-dot", vec!["media", "remux", take, "."]),
        ("usage-no-arguments", vec!["media", "remux"]),
        ("usage-no-output", vec!["media", "remux", take]),
        ("usage-extra", vec!["media", "remux", take, out, "extra"]),
        ("usage-unknown-flag", vec!["media", "remux", take, out, "--aspect", "x"]),
    ];
    for (name, argv) in &cases {
        let (mine, theirs, stamp) = both(&root, &stub, argv);
        assert_eq!(text(&mine), text(&theirs), "{name}: the front and the frozen Python disagree");
        assert_eq!(stamp, "rust\n", "{name}: answered by Rust");
        assert_eq!(root.listing(), before, "{name}: a refusal writes nothing and leaves no private directory");
        // the same request with `--json` is the document the cases compare
        let mut as_json = argv.clone();
        as_json.push("--json");
        let (mine, theirs, _) = both(&root, &stub, &as_json);
        assert_eq!(text(&mine), text(&theirs), "{name} --json");
        assert_eq!(root.listing(), before, "{name} --json");
    }
    // a refusal is exit 1 and a usage error exit 2; the refusals carry the state the case is named for
    let (mine, _, _) = both(&root, &stub, &["media", "remux", "nothing.mp4", out, "--json"]);
    assert_eq!((mine.status.code(), field(&json(&mine), "state").as_str()), (Some(1), "refused:input"));
}

#[test]
fn the_environment_decides_before_anything_is_read() {
    let _every = frozen_said::every("media_native");
    // the capability comes BEFORE the input is judged: with no usable ffmpeg a missing input is `refused:ffmpeg-absent`, the Python's order
    let root = Root::new("env");
    std::fs::write(root.p("w/take.mp4"), INPUT).unwrap();
    std::fs::write(root.p("w/not-executable"), "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(root.p("w/not-executable"), std::fs::Permissions::from_mode(0o644)).unwrap();
    let before = root.listing();
    let out = root.s("artifacts/new.mp4");
    for (name, ffmpeg) in [
        ("absent", PathBuf::from("/nonexistent/ffmpeg")),
        ("relative", PathBuf::from("ffmpeg")),
        ("a-directory", root.p("w")),
        ("not-executable", root.p("w/not-executable")),
    ] {
        for input in ["nothing.mp4", "take.mp4"] {
            let (mine, theirs, stamp) = both(&root, &ffmpeg, &["media", "remux", input, &out, "--json"]);
            assert_eq!(text(&mine), text(&theirs), "{name} / {input}");
            assert_eq!(field(&json(&mine), "state"), "refused:ffmpeg-absent", "{name} / {input}");
            assert_eq!(stamp, "rust\n");
            assert_eq!(root.listing(), before, "{name}");
        }
    }
}

#[test]
fn a_name_that_is_a_url_a_protocol_or_a_pattern_is_an_ordinary_name() {
    let _every = frozen_said::every("media_native");
    let root = Root::new("names");
    // the stand-in logs what it was handed, so a caller's string in argv would be seen
    let log = root.p("calls.log");
    let stub = root.stub(&format!("printf '%s\\n' \"$@\" >> '{}'\ncp '{{good}}' \"$dst\"", log.display()));
    let names = ["concat:a|b", "file:x", "%d.mp4", "http:/h/x", "a b.mp4", "q'uote.mp4", "uni\u{202e}code.mp4", "x=y;z.mp4", "$HOME.mp4", "-"];
    let mut n = 0;
    for name in names {
        let path = root.p("w").join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, INPUT).unwrap();
        // (the last name is `-`: a lone dash is a file name here, given after `--`... but it starts with a dash, which iris refuses by name, so it is a refusal both ways)
        let given = if name == "http:/h/x" { "http://h/x" } else { name };
        let (mine_out, theirs_out) = (format!("rs-{n}.mp4"), format!("py-{n}.mp4"));
        n += 1;
        let log_path = root.p("impl.log");
        let _ = std::fs::remove_file(&log_path);
        let mine = root.command(&front(), &stub).env("IRIS_IMPL_LOG", &log_path).args(["media", "remux", "--json", "--", given, &mine_out]).output().unwrap();
        assert_eq!(std::fs::read_to_string(&log_path).unwrap_or_default(), "rust\n", "{name}");
        // the frozen Python's answer to the same request (its output was `py-<n>.mp4`), recorded
        let theirs = frozen_said::output_of(&frozen_said::said("media_native", &[("$ROOT", root.path.to_str().unwrap())]));
        let (theirs_v, mine_v) = (json(&theirs), json(&mine));
        if name == "-" {
            assert_eq!((field(&mine_v, "state"), mine.status.code()), ("refused:input".to_string(), Some(1)), "{name}");
            assert_eq!(text(&mine).0.replace(&mine_out, "OUT"), text(&theirs).0.replace(&theirs_out, "OUT"), "{name}");
            continue;
        }
        assert_eq!((field(&mine_v, "state"), mine.status.code()), ("remuxed".to_string(), Some(0)), "{name}: {mine_v:?}");
        assert_eq!((field(&theirs_v, "state"), theirs.status.code()), ("remuxed".to_string(), Some(0)), "{name}: {theirs_v:?}");
        // the two answers are the same document once the two output names (and the paths they resolve to) are one
        let norm = |o: &Output, out: &str| text(o).0.replace(&root.s(&format!("artifacts/{out}")), "OUT");
        assert_eq!(norm(&mine, &mine_out), norm(&theirs, &theirs_out), "{name}");
        // and the two sidecars equal key by key, order included, but for the build's version and the clock
        let null_the_build = |bytes: &[u8]| {
            let mut v = pyjson::loads_text(bytes).unwrap();
            v.insert("iris_version", Value::Null);
            v.insert("written_at_unix", Value::Null);
            v
        };
        let theirs_sidecar = frozen_said::said("media_native", &[("$ROOT", root.path.to_str().unwrap())]).stdout;
        assert_eq!(null_the_build(&std::fs::read(root.p(&format!("artifacts/{mine_out}.json"))).unwrap()), null_the_build(theirs_sidecar.as_bytes()), "{name}: the sidecars");
        // the film: the stand-in writes the tiny good mp4 and the frozen Python's file was that, byte for byte (checked when it was recorded)
        assert_eq!(std::fs::read(root.p(&format!("artifacts/{mine_out}"))).unwrap(), good_mp4(), "{name}: the film");
    }
    // none of the names reached the stand-in's command line
    let seen = std::fs::read_to_string(&log).unwrap();
    for name in names.iter().filter(|n| **n != "-") {
        assert!(!seen.lines().any(|l| l.contains(name)), "{name:?} reached argv:\n{seen}");
    }
    assert!(seen.contains("source.bin"), "the stand-in did run: {seen}");
    root.assert_nothing_left_of_a_run();
}

#[test]
fn a_film_created_after_the_check_is_never_overwritten() {
    // D-20: the stand-in is the writer that wins the race (it makes the film's name while the run is in flight, after the check and before the write). The frozen Python replaces what it finds
    // there (its own docstring says the check and the rename are not atomic); the front keeps it and answers with the check's `refused:out-exists`.
    let root = Root::new("d20");
    let out = root.p("artifacts/o.mp4");
    let stub = root.stub(&format!("printf 'somebody else wrote this first' > '{}'\ncp '{{good}}' \"$dst\"", out.display()));
    std::fs::write(root.p("w/take.mp4"), INPUT).unwrap();
    let mine = root.command(&front(), &stub).args(["media", "remux", "--json", "take.mp4", &out.to_string_lossy()]).output().unwrap();
    let answer = json(&mine);
    assert_eq!((mine.status.code(), field(&answer, "state").as_str()), (Some(1), "refused:out-exists"), "{answer:?}");
    assert_eq!(field(&answer, "reason"), format!("{} already exists, and iris never replaces a file with a derived one; remove it (or name another output) and run this again", out.display()));
    assert_eq!(std::fs::read(&out).unwrap(), b"somebody else wrote this first", "the file that won the race is kept, its bytes unchanged");
    assert_eq!(root.dir_listing("artifacts"), ["o.mp4"], "no sidecar, no temporary");
    root.assert_nothing_left_of_a_run();
    // the control, when the Python was still here: the frozen Python run on the same stand-in REPLACED the file that won the race (state `remuxed`, the file holding the good mp4): that is the difference D-20 records
}


#[test]
fn a_world_writable_path_entry_is_skipped_and_never_run() {
    let _every = frozen_said::every("media_native");
    let root = Root::new_clean("path");
    std::fs::write(root.p("w/take.mp4"), INPUT).unwrap();
    let marker = |name: &str| root.p(name);
    // the stand-ins say they were STARTED, whatever they were asked, before they answer
    let started = |name: &str| format!("echo started >> '{}'", marker(name).display());
    root.stub_at("bad/ffmpeg", "bad", &started("bad-ran"), "cp '{good}' \"$dst\"");
    root.stub_at("loose/ffmpeg", "loose", &started("loose-ran"), "cp '{good}' \"$dst\"");
    root.stub_at("good/ffmpeg", "good", &started("good-ran"), "cp '{good}' \"$dst\"");
    std::fs::set_permissions(root.p("bad"), std::fs::Permissions::from_mode(0o777)).unwrap();
    std::fs::set_permissions(root.p("loose"), std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(root.p("loose/ffmpeg"), std::fs::Permissions::from_mode(0o777)).unwrap();
    std::fs::set_permissions(root.p("good"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let _ = std::fs::remove_file(marker("bad-ran"));
    let _ = std::fs::remove_file(marker("loose-ran"));
    let _ = std::fs::remove_file(marker("good-ran"));
    let run = |path: &str, ffmpeg: Option<&Path>, out: &str| {
        let mut cmd = root.command(&front(), Path::new("/unused"));
        cmd.env("PATH", path);
        match ffmpeg {
            Some(p) => cmd.env("IRIS_FFMPEG", p),
            None => cmd.env_remove("IRIS_FFMPEG"),
        };
        cmd.args(["media", "remux", "--json", "take.mp4", out]).output().unwrap()
    };
    // a world-writable directory and a world-writable binary come first on the PATH; the search goes on to the safe one, and neither is ever started
    let both_bad = format!("{}:{}:{}", root.s("bad"), root.s("loose"), root.s("good"));
    let mine = run(&both_bad, None, "ok.mp4");
    let answer = json(&mine);
    assert_eq!(field(&answer, "state"), "remuxed", "{answer:?}");
    let Some(Value::List(post)) = answer.get("post") else { panic!("{answer:?}") };
    assert_eq!(field(&post[0], "version"), "9.9.9-good", "the safe entry is the one that ran");
    assert!(!marker("bad-ran").exists(), "the world-writable directory's ffmpeg was never started");
    assert!(!marker("loose-ran").exists(), "the world-writable ffmpeg was never started");
    assert!(marker("good-ran").exists());
    // with nothing safe, the answer is the absent refusal and it says what was skipped; still nothing is started
    let _ = std::fs::remove_file(marker("good-ran"));
    let only_bad = format!("{}:{}", root.s("bad"), root.s("loose"));
    let mine = run(&only_bad, None, "none.mp4");
    let answer = json(&mine);
    assert_eq!((mine.status.code(), field(&answer, "state").as_str()), (Some(1), "refused:ffmpeg-absent"), "{answer:?}");
    assert!(field(&answer, "reason").contains("world-writable"), "{answer:?}");
    assert!(!marker("bad-ran").exists() && !marker("loose-ran").exists());
    assert!(!root.p("artifacts/none.mp4").exists());
    // the frozen Python's answer to the same request on the same PATH (`none.mp4`), recorded: word for word the one above
    let theirs = frozen_said::said("media_native", &[("$ROOT", root.path.to_str().unwrap())]);
    assert_eq!(String::from_utf8_lossy(&mine.stdout), theirs.stdout, "the frozen Python's answer, word for word");
    // the control that the markers CAN fire: `IRIS_FFMPEG` names a world-writable binary on purpose, and then it runs
    let bad = root.p("bad/ffmpeg");
    let mine = run(&only_bad, Some(&bad), "named.mp4");
    assert_eq!(field(&json(&mine), "state"), "remuxed");
    assert!(marker("bad-ran").exists(), "an operator's override names a world-writable binary on purpose, and it ran");
    root.assert_nothing_left_of_a_run();
}

#[test]
fn an_armed_test_clock_refuses_before_anything_is_probed() {
    let _every = frozen_said::every("media_native");
    // C-30: IRIS_TEST_CLOCK arms only inside one private root; armed, ffmpeg is never started and the answer names the state, before the capability is asked
    let root = Root::new("clock");
    for d in ["state/home", "state/tmp", "state/art", "state/cfg", "state/xs"] {
        std::fs::create_dir_all(root.p(d)).unwrap();
    }
    std::fs::set_permissions(root.p("state/art"), std::fs::Permissions::from_mode(0o700)).unwrap();
    let ran = root.p("ran");
    let stub = root.stub_at("bin/ffmpeg", "stub", &format!("echo started >> '{}'", ran.display()), "cp '{good}' \"$dst\"");
    let _ = std::fs::remove_file(&ran); // the stand-in's own readiness check started it once
    std::fs::write(root.p("w/take.mp4"), INPUT).unwrap();
    let armed = |bin: &Path| {
        let mut cmd = root.command(bin, &stub);
        cmd.env("HOME", root.p("state/home"))
            .env("TMPDIR", root.p("state/tmp"))
            .env("XDG_CONFIG_HOME", root.p("state/cfg"))
            .env("XDG_STATE_HOME", root.p("state/xs"))
            .env("IRIS_ARTIFACT_ROOT", root.p("state/art"))
            .env("IRIS_TEST_CLOCK", "1000");
        cmd.args(["media", "remux", "--json", "take.mp4", "o.mp4"]).output().unwrap()
    };
    let mine = armed(&front());
    let theirs = frozen_said::output_of(&frozen_said::said("media_native", &[("$ROOT", root.path.to_str().unwrap())]));
    assert_eq!(text(&mine), text(&theirs), "the front and the Python agree");
    let answer = json(&mine);
    assert_eq!((mine.status.code(), field(&answer, "state").as_str(), field(&answer, "capability").as_str()), (Some(1), "refused:test-clock", "remux"), "{answer:?}");
    assert!(!ran.exists(), "nothing was started");
    assert_eq!(root.dir_listing("state/art"), Vec::<String>::new());
}
