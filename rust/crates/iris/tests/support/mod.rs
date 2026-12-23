//! Shared by the integration tests that run the real front binary: a throwaway install tree whose `bin/iris` is a
//! SENTINEL (a shell script that reports everything it was given and is the stand-in for the frozen Python), the front
//! binary placed where the layout rule finds that sentinel, and a runner that gives a process an exact environment.
#![allow(dead_code)]
#![cfg(unix)]

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

/// What the sentinel does: it prints what the Python would have been given (argv, the working directory, stdin, the
/// whole environment) on stdout, a line on stderr, notes that it ran, and exits with `SENTINEL_EXIT`.
pub const SENTINEL: &str = r#"#!/bin/sh
printf 'argv0=%s\n' "$0"
for a in "$@"; do printf 'arg=[%s]\n' "$a"; done
printf 'cwd=%s\n' "$(pwd)"
printf 'pid=%s\n' "$$" > /dev/null
echo '--stdin--'
cat
echo '--env--'
env | sort
echo 'sentinel-stderr-line' >&2
[ -z "$SENTINEL_RAN" ] || echo ran >> "$SENTINEL_RAN"
exit "${SENTINEL_EXIT:-0}"
"#;

pub struct Tree {
    pub root: PathBuf,
    /// The front binary, placed at `<root>/rust/target/debug/iris`.
    pub front: PathBuf,
    /// The sentinel, `<root>/bin/iris`.
    pub sentinel: PathBuf,
    pub cwd: PathBuf,
    pub log: PathBuf,
    pub ran: PathBuf,
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

pub fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("iris-front-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("a scratch directory");
    fs::canonicalize(&dir).expect("a canonical scratch directory")
}

pub fn executable(path: &Path) {
    let mut perm = fs::metadata(path).unwrap().permissions();
    perm.set_mode(0o755);
    fs::set_permissions(path, perm).unwrap();
}

/// An install tree around a copy of `front`, with the sentinel as its `bin/iris`.
pub fn tree(name: &str, front: &Path) -> Tree {
    let root = scratch(name);
    fs::create_dir_all(root.join("bin")).unwrap();
    fs::create_dir_all(root.join("iris")).unwrap();
    fs::create_dir_all(root.join("rust/target/debug")).unwrap();
    fs::create_dir_all(root.join("cwd")).unwrap();
    fs::write(root.join("iris/cli.py"), "").unwrap();
    fs::write(root.join("bin/iris"), SENTINEL).unwrap();
    executable(&root.join("bin/iris"));
    let placed = root.join("rust/target/debug/iris");
    fs::copy(front, &placed).unwrap();
    executable(&placed);
    Tree {
        sentinel: root.join("bin/iris"),
        front: placed,
        cwd: root.join("cwd"),
        log: root.join("impl.log"),
        ran: root.join("ran"),
        root,
    }
}

pub struct Run {
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl Run {
    pub fn out(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
    pub fn err(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

/// Run `bin` with EXACTLY this environment (nothing inherited), in `cwd`, with `stdin`.
///
/// A file this test process has just written (a copy of the front, the stand-in script) can be refused with `ETXTBSY`
/// ("Text file busy") when another test thread forks while the writer's descriptor is still open: the child holds it until it
/// execs. It is a property of tests that write executables and run them in one process, so the run is retried (with the same
/// arguments, environment and stdin, 50 times, 20 ms apart) when the refusal is that exact one, either from the spawn or from the
/// front's own exec of the stand-in (its named exit 126 and the OS message). Nothing else is retried.
pub fn run(bin: &Path, cwd: &Path, args: &[OsString], env: &[(&str, OsString)], stdin: &[u8]) -> Run {
    for attempt in 0..50 {
        let mut command = Command::new(bin);
        command.args(args).current_dir(cwd).env_clear().stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        for (k, v) in env {
            command.env(k, v);
        }
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && attempt < 49 => {
                std::thread::sleep(std::time::Duration::from_millis(20));
                continue;
            }
            Err(e) => panic!("the binary did not start: {e:?}"),
        };
        let mut pipe = child.stdin.take().unwrap();
        let data = stdin.to_vec();
        let writer = std::thread::spawn(move || {
            let _ = pipe.write_all(&data);
        });
        let out = child.wait_with_output().expect("wait");
        writer.join().unwrap();
        let run = Run { code: out.status.code(), stdout: out.stdout, stderr: out.stderr };
        if run.code == Some(126) && run.err().contains("Text file busy") && attempt < 49 {
            std::thread::sleep(std::time::Duration::from_millis(20));
            continue;
        }
        return run;
    }
    unreachable!("the last attempt returns")
}

/// `Command::spawn`, retried on `ETXTBSY` for the reason `run` gives.
pub fn spawn(command: &mut Command) -> std::process::Child {
    for attempt in 0..50 {
        match command.spawn() {
            Ok(child) => return child,
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && attempt < 49 => std::thread::sleep(std::time::Duration::from_millis(20)),
            Err(e) => panic!("the binary did not start: {e:?}"),
        }
    }
    unreachable!("the last attempt returns")
}

pub fn os(v: &[&str]) -> Vec<OsString> {
    v.iter().map(OsString::from).collect()
}

pub fn base_env(t: &Tree) -> Vec<(&'static str, OsString)> {
    vec![("PATH", OsString::from("/usr/bin:/bin")), ("SENTINEL_RAN", t.ran.clone().into_os_string())]
}

pub fn with(mut env: Vec<(&'static str, OsString)>, k: &'static str, v: impl AsRef<OsStr>) -> Vec<(&'static str, OsString)> {
    env.retain(|(name, _)| *name != k);
    env.push((k, v.as_ref().to_os_string()));
    env
}

pub fn stamps(t: &Tree) -> Option<String> {
    fs::read_to_string(&t.log).ok()
}

pub fn sentinel_ran(t: &Tree) -> bool {
    t.ran.exists()
}

/// A nested `cargo build` must see the environment the gate's own build of the conformance front saw, or it finds that build stale. A test process inherits `CARGO_MANIFEST_DIR` and the
/// `CARGO_PKG_*` of its OWN crate, and `ring`'s build script tracks them, so a nested build that kept them rebuilt `ring` and everything above it (about 22 s, every other test of the
/// group waiting on cargo's lock) even though the gate had built the very same front into the very same directory a few seconds before.
pub fn cargo_env_of_a_plain_build(cmd: &mut Command) -> &mut Command {
    for (name, _) in std::env::vars_os() {
        let text = name.to_string_lossy();
        if text.starts_with("CARGO_PKG_") || text.starts_with("CARGO_BIN_EXE_") || matches!(text.as_ref(), "CARGO_MANIFEST_DIR" | "CARGO_CRATE_NAME" | "CARGO_BIN_NAME" | "CARGO_PRIMARY_PACKAGE" | "CARGO_TARGET_TMPDIR") {
            cmd.env_remove(&name);
        }
    }
    cmd
}

/// The CONFORMANCE build of the front (`cargo build -p iris --features conformance`), built once per test binary into a target directory of its own (the outer build holds the
/// workspace's). It is the one build that honours `IRIS_ROUTE_TABLE`, so it is where a test says a parser goes to the frozen Python BY NAME (`media/remux=python`, `*=python`):
/// the shipped table has no Python route since P8-48c stage 2, and a hand-over a test needs is an entry it writes itself.
pub fn conformance_binary() -> &'static PathBuf {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(|| {
        let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let target = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("conformance-build");
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let mut build = Command::new(cargo);
        build.current_dir(&workspace).args(["build", "-p", "iris", "--bin", "iris", "--features", "conformance", "--locked", "--offline"]).env("CARGO_TARGET_DIR", &target);
        let out = cargo_env_of_a_plain_build(&mut build).output().expect("cargo did not start");
        assert!(out.status.success(), "the conformance build failed:\n{}", String::from_utf8_lossy(&out.stderr));
        let bin = target.join("debug/iris");
        assert!(bin.is_file(), "no binary at {}", bin.display());
        bin
    })
}

/// The SHIPPED build of the front (what a release build is: no row-scoped table, no Python override).
pub fn shipped_binary() -> PathBuf {
    assert!(!iris_front::CONFORMANCE_BUILD, "these tests judge the shipped build: run `cargo test` without --features conformance");
    PathBuf::from(env!("CARGO_BIN_EXE_iris"))
}
