//! `iris serve` and `iris down` held to the frozen Python from outside (P8-32): the same setup and the same argv in a private root, answered by the Rust
//! front, and the stdout (the human form and `--json`), the stderr and the exit code compared byte for byte with what `bin/iris` answered to the same
//! request, RECORDED from it at the cutover (`tests/data/frozen/serve_down_differential.json`, the `iris/` tree `c1b1bc7e`, not `f22224b` (`frozen_said::PROVENANCE`), read through `frozen_said`), the root's path
//! turned into `$ROOT` on both sides. A recording that is missing or a call it does not hold FAILS the test: a front compared with itself, or with
//! nothing, must never pass (the file was one such after the Python half was cut out of it, until this recording came back).
//!
//! These are the answers a process-free setup can reach: an unknown repo, a refused sandbox, a remote profile, a profile file that replaces a shipped
//! profile (valid or not), a checkout that is not there, a command that cannot start, and a corrupt, newer, empty, stale or dead-pid registry. NOT here: a
//! `down --sessions` that ends a CONFIRMED live session (an earlier draft of this file had one, and it was vacuous: neither implementation confirmed
//! its record, both said `closed 0 session(s)`, and it leaked its stand-in processes; it was removed rather than kept as a claim it did not hold). The
//! cases that start a REAL server and stop it with the other implementation are `serve_down_native.rs`.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

mod frozen_said;

fn front() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_iris"))
}

struct Root {
    path: PathBuf,
}

impl Root {
    fn new(tag: &str) -> Root {
        let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
        let path = std::env::temp_dir().join(format!("iris-sdd-{tag}-{}-{n:08x}", std::process::id()));
        for d in ["home", "tmp", "config/iris/profiles", "state/iris", "bin"] {
            std::fs::create_dir_all(path.join(d)).unwrap();
        }
        // a format 2 file's powers want an owner-only profiles directory, whatever the umask of the box that runs this
        std::fs::set_permissions(path.join("config/iris/profiles"), std::fs::Permissions::from_mode(0o700)).unwrap();
        Root { path }
    }

    fn put(&self, rel: &str, body: &str) -> PathBuf {
        let at = self.path.join(rel);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(&at, body).unwrap();
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o600)).unwrap();
        at
    }

    fn run(&self, args: &[&str], path_dirs: &str) -> (String, String, i32) {
        let program = front();
        let at = |p: &str| self.path.join(p).to_string_lossy().into_owned();
        let out = Command::new(program)
            .args(args)
            .env_clear()
            .env("HOME", at("home"))
            .env("TMPDIR", at("tmp"))
            .env("XDG_STATE_HOME", at("state"))
            .env("XDG_CONFIG_HOME", at("config"))
            .env("IRIS_STATE", at("state/servers.json"))
            .env("IRIS_SESSIONS", at("state/sessions.json"))
            .env("PATH", path_dirs)
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .current_dir(&self.path)
            .stdin(Stdio::null())
            .output()
            .expect("run iris");
        let norm = |b: &[u8]| String::from_utf8_lossy(b).replace(self.path.to_string_lossy().as_ref(), "$ROOT");
        (norm(&out.stdout), norm(&out.stderr), out.status.code().unwrap_or(-1))
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap().trim().to_string()
}

const SANDBOXES: &str = "{\"p5\": {\"base\": \"remote-demo\", \"port\": 18443, \"connect\": \"127.0.0.1\", \"ca_file\": \"$ROOT/config/sbx-ca.crt\", \"spki\": \"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\"}}";

/// iris ships no profile, so what the requests below name are profile FILES: a guarded remote one (`remote-demo`, https on a `.test` host), a local one that starts nothing
/// (`demo`), and two that start a dev server (`demo-serve`, `demo-npm`, neither with a checkout unless a case makes one).
fn demo_profiles(r: &Root) {
    r.put("config/iris/profiles/remote-demo.json", "{\"format\": 2, \"name\": \"remote-demo\", \"port\": 443, \"routes\": [\"/app/\"], \"scheme\": \"https\", \"host\": \"remote-demo.example.test\", \"remote\": true}");
    r.put("config/iris/profiles/demo.json", "{\"format\": 1, \"name\": \"demo\", \"port\": 43020, \"routes\": [\"/\"]}");
    r.put("config/iris/profiles/demo-serve.json", "{\"format\": 2, \"name\": \"demo-serve\", \"port\": 43021, \"routes\": [\"/\"], \"start\": \"npx vite --port 43021 --strictPort\"}");
    r.put("config/iris/profiles/demo-npm.json", "{\"format\": 2, \"name\": \"demo-npm\", \"port\": 43022, \"routes\": [\"/\"], \"start\": \"npm run dev\"}");
}

fn declare_sandbox(r: &Root) {
    demo_profiles(r);
    r.put("config/iris/sandboxes.json", &SANDBOXES.replace("$ROOT", &r.path.to_string_lossy()));
    r.put("config/sbx-ca.crt", "not a real certificate, the profile layer only needs a file\n");
}

fn local_profile(r: &Root, name: &str, body: &str) {
    r.put(&format!("config/iris/profiles/{name}.json"), body);
}

/// Run one scenario in a private root and require the stdout, stderr and exit code the frozen Python recorded for the same request, for the human form and `--json`.
fn same(name: &str, setup: impl Fn(&Root), argv: &[&str], path_dirs: &str) {
    for extra in [&[][..], &["--json"]] {
        let mut args: Vec<&str> = argv.to_vec();
        args.extend_from_slice(extra);
        let rs = Root::new(&format!("{name}-r"));
        setup(&rs);
        let (rust_out, rust_err, rust_code) = rs.run(&args, &path_dirs.replace("$ROOT", &rs.path.to_string_lossy()));
        let py = frozen_said::said("serve_down_differential", &[]);
        assert_eq!((rust_out.as_str(), rust_err.as_str(), Some(rust_code)), (py.stdout.as_str(), py.stderr.as_str(), py.code), "{name} {args:?}");
    }
}

const NO_TOOLS: &str = "/usr/bin:/bin";

#[test]
fn serve_refusals_are_the_pythons_word_for_word() {
    let _every = frozen_said::every("serve_down_differential");
    same("nosuch", |_| {}, &["serve", "no-such-repo"], NO_TOOLS);
    same("empty", |_| {}, &["serve", ""], NO_TOOLS);
    same("remote", demo_profiles, &["serve", "remote-demo"], NO_TOOLS);
    same("notours", demo_profiles, &["serve", "demo"], NO_TOOLS);
    same("notours2", demo_profiles, &["serve", "demo"], NO_TOOLS);
    same("norepo", demo_profiles, &["serve", "demo-serve"], NO_TOOLS);
    same("norepo2", demo_profiles, &["serve", "demo-npm"], NO_TOOLS);
}

#[test]
fn serve_resolves_a_profile_file_the_way_the_python_does() {
    let _every = frozen_said::every("serve_down_differential");
    // a file replaces the shipped profile of its name WHOLE (and a file carries no `start`), so the server is not iris's to start
    same("local-whole", |r| local_profile(r, "demo", "{\"format\": 1, \"name\": \"demo\", \"port\": 5190, \"routes\": [\"/\"]}"), &["serve", "demo"], NO_TOOLS);
    same("local-only", |r| local_profile(r, "myapp", "{\"port\": 5191, \"routes\": [\"/\"]}"), &["serve", "myapp"], NO_TOOLS);
    // an invalid file is no profile, and there is no shipped one of its name to fall back to
    same("local-invalid", |r| local_profile(r, "demo", "{\"port\": \"nope\"}"), &["serve", "demo"], NO_TOOLS);
    same("local-invalid-unknown", |r| local_profile(r, "typo", "{\"port\": \"nope\"}"), &["serve", "typo"], NO_TOOLS);
    same("local-bad-name", |r| { r.put("config/iris/profiles/Bad Name.json", "{}"); }, &["serve", "Bad Name"], NO_TOOLS);
    // a format 1 file cannot say where an app is served, so it cannot make a remote profile of itself
    same("local-remote", |r| local_profile(r, "remote-demo", "{\"format\": 1, \"name\": \"remote-demo\", \"port\": 443, \"host\": \"remote-demo.example.test\"}"), &["serve", "remote-demo"], NO_TOOLS);
}

#[test]
fn serve_of_a_sandbox_name_resolves_from_the_sandbox_file_or_is_refused() {
    let _every = frozen_said::every("serve_down_differential");
    same("sbx-undeclared", demo_profiles, &["serve", "remote-demo@p5"], NO_TOOLS);
    same("sbx-declared", declare_sandbox, &["serve", "remote-demo@p5"], NO_TOOLS);
    same("sbx-other", declare_sandbox, &["serve", "remote-demo@p6"], NO_TOOLS);
    same("sbx-local-base", declare_sandbox, &["serve", "demo@p5"], NO_TOOLS);
    same("sbx-unknown-base", declare_sandbox, &["serve", "nosuch@p5"], NO_TOOLS);
    same("sbx-hostile", demo_profiles, &["serve", "remote-demo@p5\u{1b}[31m\u{202e}evil\u{7}\nFORGED"], NO_TOOLS);
    same("sbx-broken-file", |r| {
        demo_profiles(r);
        r.put("config/iris/sandboxes.json", "{broken");
    }, &["serve", "remote-demo@p5"], NO_TOOLS);
}

#[test]
fn serve_of_a_command_that_cannot_start_is_a_start_failed_with_the_shells_exit_code() {
    let _every = frozen_said::every("serve_down_differential");
    // the checkout is there and `npm` is not on PATH: the shell answers 127 before the port answers
    same(
        "start-failed",
        |r| {
            demo_profiles(r);
            std::fs::create_dir_all(r.path.join("home/demo-npm")).unwrap();
        },
        &["serve", "demo-npm"],
        NO_TOOLS,
    );
    // and a wrapper that exits at once with another code, leaving nothing
    same(
        "start-failed-3",
        |r| {
            demo_profiles(r);
            std::fs::create_dir_all(r.path.join("home/demo-npm")).unwrap();
            let p = r.put("bin/npm", "#!/bin/sh\nexit 3\n");
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        },
        &["serve", "demo-npm"],
        "$ROOT/bin:/usr/bin:/bin",
    );
    // the checkout one level down (`~/*/name`), the first sorted hit
    same(
        "nested-repo",
        |r| {
            demo_profiles(r);
            std::fs::create_dir_all(r.path.join("home/work/demo-npm")).unwrap();
        },
        &["serve", "demo-npm"],
        NO_TOOLS,
    );
}

#[test]
fn down_answers_are_the_pythons_word_for_word() {
    let _every = frozen_said::every("serve_down_differential");
    same("nothing", |_| {}, &["down"], NO_TOOLS);
    same("unrecorded", |_| {}, &["down", "never-started"], NO_TOOLS);
    same("remote", demo_profiles, &["down", "remote-demo"], NO_TOOLS);
    same("sbx-undeclared", demo_profiles, &["down", "remote-demo@p5"], NO_TOOLS);
    same("sbx-declared", declare_sandbox, &["down", "remote-demo@p5"], NO_TOOLS);
    same("sbx-hostile", demo_profiles, &["down", "remote-demo@p5\u{1b}[31m\u{202e}evil\u{7}\nFORGED"], NO_TOOLS);
    same("sessions-empty", |_| {}, &["down", "--sessions"], NO_TOOLS);
    same("sessions-and-repo", |_| {}, &["down", "never-started", "--sessions"], NO_TOOLS);
    same("sessions-and-remote", demo_profiles, &["down", "remote-demo", "--sessions"], NO_TOOLS);
    same("servers-corrupt", |r| {
        r.put("state/servers.json", "this is not json {");
    }, &["down", "demo"], NO_TOOLS);
    same("sessions-corrupt", |r| {
        r.put("state/sessions.json", "this is not json {");
    }, &["down", "--sessions"], NO_TOOLS);
    same("servers-newer", |r| {
        r.put("state/servers.json", &format!("{{\"boot_id\": \"{}\", \"version\": 2, \"servers\": {{}}}}", boot_id()));
    }, &["down", "demo"], NO_TOOLS);
    same("servers-stale-boot", |r| {
        r.put("state/servers.json", "{\"boot_id\": \"not-this-boot\", \"servers\": {\"demo\": {\"pid\": 1, \"pgid\": 1}}}");
    }, &["down", "demo"], NO_TOOLS);
    same("servers-dead-pid", |r| {
        r.put("state/servers.json", &format!("{{\"boot_id\": \"{}\", \"servers\": {{\"demo\": {{\"pid\": 2147483646, \"pgid\": 2147483646, \"exe\": \"/bin/x\", \"starttime\": 1, \"port\": 43020, \"cmd\": \"x\", \"started_at\": 1.0, \"holder\": null}}}}}}", boot_id()));
    }, &["down", "demo"], NO_TOOLS);
}
