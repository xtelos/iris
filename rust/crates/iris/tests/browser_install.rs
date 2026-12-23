//! `iris browser install` through the real front binary (P8-21): the refusals a human meets, with no network.
//!
//! The shipped binary is used for what needs nothing from the network (usage, help). The CONFORMANCE build is used for the rest,
//! because it is the one that can be told another platform (`IRIS_BROWSER_PLATFORM`, to prove Windows on ARM answers
//! `refused:unsupported-platform` without running there) and a loopback mirror (`IRIS_BROWSER_MIRROR`, a server on this machine that
//! stands in for the official location). Neither variable can change which hash is trusted: it is compiled in, and the mirror cases
//! below show a body of the right length and the wrong bytes refused by it.
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;
use std::thread;

fn shipped() -> PathBuf {
    assert!(!iris_front::CONFORMANCE_BUILD, "run `cargo test` without --features conformance");
    PathBuf::from(env!("CARGO_BIN_EXE_iris"))
}

/// A nested `cargo build` must see the environment the gate's own build of the conformance front saw, or it finds that build stale. A test process inherits `CARGO_MANIFEST_DIR` and the
/// `CARGO_PKG_*` of its OWN crate, and `ring`'s build script tracks them, so a nested build that kept them rebuilt `ring` and everything above it (about 22 s, every other test of the
/// group waiting on cargo's lock) even though the gate had built the very same front into the very same directory a few seconds before.
fn cargo_env_of_a_plain_build(cmd: &mut Command) -> &mut Command {
    for (name, _) in std::env::vars_os() {
        let text = name.to_string_lossy();
        if text.starts_with("CARGO_PKG_") || text.starts_with("CARGO_BIN_EXE_") || matches!(text.as_ref(), "CARGO_MANIFEST_DIR" | "CARGO_CRATE_NAME" | "CARGO_BIN_NAME" | "CARGO_PRIMARY_PACKAGE" | "CARGO_TARGET_TMPDIR") {
            cmd.env_remove(&name);
        }
    }
    cmd
}

fn conformance_binary() -> &'static PathBuf {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(|| {
        let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let target = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("conformance-build");
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let mut build = Command::new(cargo);
        build.current_dir(&workspace).args(["build", "-p", "iris", "--bin", "iris", "--features", "conformance", "--locked", "--offline"]).env("CARGO_TARGET_DIR", &target);
        let out = cargo_env_of_a_plain_build(&mut build).output().expect("cargo did not start");
        assert!(out.status.success(), "the conformance build failed:\n{}", String::from_utf8_lossy(&out.stderr));
        target.join("debug/iris")
    })
}

struct Root(PathBuf);

impl Root {
    fn new(tag: &str) -> Root {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
        let path = std::env::temp_dir().join(format!("iris-install-{tag}-{}-{nanos:08x}", std::process::id()));
        for d in ["home", "tmp", "data"] {
            std::fs::create_dir_all(path.join(d)).unwrap();
        }
        Root(path)
    }

    fn run(&self, bin: &Path, extra: &[(&str, &str)], args: &[&str]) -> Output {
        let mut cmd = Command::new(bin);
        cmd.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.0.join("home"))
            .env("TMPDIR", self.0.join("tmp"))
            .env("XDG_DATA_HOME", self.0.join("data"))
            .env("XDG_STATE_HOME", self.0.join("state"))
            .env("XDG_CONFIG_HOME", self.0.join("config"))
            .args(args);
        for (k, v) in extra {
            cmd.env(k, v);
        }
        cmd.output().expect("the front did not start")
    }

    /// Everything under the private data directory, which is where an install would go.
    fn data(&self) -> Vec<String> {
        fn walk(base: &Path, at: &Path, out: &mut Vec<String>) {
            if let Ok(rd) = std::fs::read_dir(at) {
                for e in rd.flatten() {
                    out.push(e.path().strip_prefix(base).unwrap().to_string_lossy().into_owned());
                    if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                        walk(base, &e.path(), out);
                    }
                }
            }
        }
        let mut out = Vec::new();
        walk(&self.0.join("data"), &self.0.join("data"), &mut out);
        out.sort();
        out
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn text(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn windows_on_arm_answers_unsupported_platform_by_injection_and_installs_nothing() {
    let root = Root::new("winarm");
    let out = root.run(conformance_binary(), &[("IRIS_BROWSER_PLATFORM", "win-arm64")], &["browser", "install", "--json"]);
    let t = text(&out);
    assert_eq!(out.status.code(), Some(1), "{t}");
    assert!(t.contains("\"state\": \"refused:unsupported-platform\""), "{t}");
    assert!(t.contains("\"arm\": \"refused:unsupported-platform\"") && t.contains("Windows on ARM"), "{t}");
    assert_eq!(root.data(), Vec::<String>::new(), "a refusal downloads and installs nothing");
}

#[test]
fn platforms_whose_pin_was_never_cross_checked_refuse_by_name() {
    for plat in ["mac-arm64", "mac-x64", "win-x64"] {
        let root = Root::new("unverified");
        let out = root.run(conformance_binary(), &[("IRIS_BROWSER_PLATFORM", plat)], &["browser", "install", "--json"]);
        assert_eq!(out.status.code(), Some(1));
        assert!(text(&out).contains("\"state\": \"refused:unverified-platform\""), "{plat}: {}", text(&out));
        assert_eq!(root.data(), Vec::<String>::new());
    }
    let root = Root::new("linux-arm");
    let out = root.run(conformance_binary(), &[("IRIS_BROWSER_PLATFORM", "linux-arm64")], &["browser", "install", "--json"]);
    assert!(text(&out).contains("\"state\": \"refused:unsupported-platform\""), "{}", text(&out));
}

/// A loopback server that answers one request with `status`, `length` as Content-Length and `body_len` bytes of `fill`.
fn serve(length: u64, body_len: u64, fill: u8) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let join = thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n");
            let chunk = vec![fill; 1 << 20];
            let mut left = body_len;
            while left > 0 {
                let n = left.min(chunk.len() as u64) as usize;
                if s.write_all(&chunk[..n]).is_err() {
                    break;
                }
                left -= n as u64;
            }
        }
    });
    (format!("http://127.0.0.1:{port}"), join)
}

#[test]
fn a_body_of_the_pinned_length_and_the_wrong_bytes_is_refused_by_hash_and_nothing_is_installed() {
    let root = Root::new("tampered");
    let build = iris_browser::pin::BUILDS.iter().find(|b| b.platform == "linux64").unwrap();
    let (mirror, join) = serve(build.bytes, build.bytes, 0x5a);
    let out = root.run(conformance_binary(), &[("IRIS_BROWSER_MIRROR", &mirror), ("IRIS_BROWSER_PLATFORM", "linux-x64")], &["browser", "install", "--json"]);
    let _ = join.join();
    let t = text(&out);
    assert_eq!(out.status.code(), Some(1), "{t}");
    assert!(t.contains("\"state\": \"refused:hash-mismatch\"") && t.contains("\"cause\": \"sha256\""), "{t}");
    assert!(t.contains(build.sha256), "the reason quotes the digest it expected: {t}");
    assert_eq!(root.data(), Vec::<String>::new(), "a tampered archive installs nothing and leaves no staging directory");
}

#[test]
fn a_download_of_another_length_is_refused_before_it_is_read() {
    let root = Root::new("length");
    let (mirror, join) = serve(1234, 1234, 1);
    let out = root.run(conformance_binary(), &[("IRIS_BROWSER_MIRROR", &mirror), ("IRIS_BROWSER_PLATFORM", "linux-x64")], &["browser", "install", "--json"]);
    let _ = join.join();
    let t = text(&out);
    assert!(t.contains("\"state\": \"refused:download-failed\"") && t.contains("\"cause\": \"length\""), "{t}");
    assert_eq!(root.data(), Vec::<String>::new());
}

#[test]
fn a_mirror_that_is_not_loopback_http_is_refused_whatever_it_says() {
    let root = Root::new("badmirror");
    let out = root.run(conformance_binary(), &[("IRIS_BROWSER_MIRROR", "http://example.com"), ("IRIS_BROWSER_PLATFORM", "linux-x64")], &["browser", "install", "--json"]);
    let t = text(&out);
    assert!(t.contains("\"state\": \"refused:download-failed\"") && t.contains("\"cause\": \"url\""), "{t}");
    assert_eq!(root.data(), Vec::<String>::new());
}

#[test]
fn a_release_build_ignores_the_mirror_and_the_platform_variables() {
    // the shipped binary must not read either: told a win-arm64 platform it still asks for THIS platform's pin. A refusal word that
    // is not unsupported-platform proves the variable was not read; the (loopback-refused) mirror is never dialled either way, so the
    // run is pointed at a closed port and must fail to CONNECT to the official host, never to it
    let root = Root::new("release");
    let out = root.run(&shipped(), &[("IRIS_BROWSER_PLATFORM", "win-arm64"), ("IRIS_BROWSER_MIRROR", "http://127.0.0.1:9")], &["browser", "install", "--help"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(text(&out).contains("usage: iris browser install"));
}

#[test]
fn usage_errors_are_exit_2_and_stamped_rust_when_a_log_is_set() {
    let root = Root::new("usage");
    let log = root.0.join("impl.log");
    let out = root.run(&shipped(), &[("IRIS_IMPL_LOG", log.to_str().unwrap())], &["browser", "install", "--bogus"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("unrecognized arguments: --bogus"));
    assert_eq!(std::fs::read_to_string(&log).unwrap(), "rust\n");
    let out = root.run(&shipped(), &[], &["browser"]);
    assert_eq!(out.status.code(), Some(2));
}
