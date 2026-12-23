//! P8-34 owed from P8-20: `session`, `media` and `tab` with no sub-verb are verbs whose handler only prints the usage, and the frozen `cli.main` reaps BEFORE it runs a verb,
//! so `iris session` alone collects what a dead session left. Before this row the front handed all three to the Python for that reason; the reaper is native now, so the front
//! reaps and then answers the usage itself. This holds that the reap HAPPENED, which no usage text can show: a registry holding a record whose browser is gone and the
//! profile directory it named, run through each group verb by the Rust front and by the frozen Python, each in a root of its own, and the same afterwards:
//! exit 2, the usage on stdout, the record dropped, the directory removed, a stamp that says `rust` where the Rust answered. The Python's side is RECORDED
//! (`tests/data/frozen/session_group_reaps.json`, the `iris/` tree `c1b1bc7e`, not `f22224b` (`frozen_said::PROVENANCE`), read through `frozen_said`); no Python runs here.
#![cfg(unix)]

use std::path::PathBuf;
use std::process::{Command, Stdio};

mod frozen_said;

fn front() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_iris"))
}

struct World {
    root: PathBuf,
    profile: PathBuf,
}

impl World {
    /// A registry with one record whose browser is gone (a pid that ended) and the real, contained profile directory it names.
    fn new(tag: &str) -> World {
        let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
        let root = std::env::temp_dir().join(format!("iris-group-{tag}-{}-{n:08x}", std::process::id()));
        for d in ["home", "tmp", "state", "config"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        let dead = {
            let mut c = Command::new("true").stdout(Stdio::null()).spawn().unwrap();
            let pid = c.id();
            c.wait().unwrap();
            pid
        };
        let profile = root.join("tmp/iris-session-left-behind");
        std::fs::create_dir_all(profile.join("Default")).unwrap();
        std::fs::write(profile.join("Default/Preferences"), "{}").unwrap();
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap().trim().to_string();
        let registry = format!(
            "{{\n  \"boot_id\": \"{boot}\",\n  \"version\": 1,\n  \"sessions\": {{\n    \"s{dead}\": {{\n      \"pid\": {dead},\n      \"pgid\": {dead},\n      \"exe\": \"/usr/bin/chrome-headless-shell\",\n      \"starttime\": 1,\n      \"url\": \"http://localhost:1/\",\n      \"user_data_dir\": \"{}\",\n      \"artifact_dir\": \"{}/state/artifacts/s{dead}\",\n      \"opened_at\": 1.0,\n      \"deadline\": 2.0,\n      \"ttl\": 600.0,\n      \"blackhole\": true,\n      \"holder\": null\n    }}\n  }}\n}}",
            profile.display(),
            root.display()
        );
        std::fs::write(root.join("state/sessions.json"), registry).unwrap();
        World { root, profile }
    }

    fn run(&self, bin: &PathBuf, args: &[&str]) -> (String, i32) {
        let at = |p: &str| self.root.join(p).to_string_lossy().into_owned();
        let out = Command::new(bin)
            .args(args)
            .env_clear()
            .env("HOME", at("home"))
            .env("TMPDIR", at("tmp"))
            .env("XDG_STATE_HOME", at("state"))
            .env("XDG_CONFIG_HOME", at("config"))
            .env("IRIS_STATE", at("state/servers.json"))
            .env("IRIS_SESSIONS", at("state/sessions.json"))
            .env("IRIS_CHROME", "/nonexistent")
            .env("IRIS_IMPL_LOG", at("impl.log"))
            .env("PATH", "/usr/local/bin:/usr/bin:/bin")
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .current_dir(&self.root)
            .stdin(Stdio::null())
            .output()
            .expect("run iris");
        (String::from_utf8_lossy(&out.stdout).into_owned(), out.status.code().unwrap_or(-1))
    }

    fn registry(&self) -> String {
        std::fs::read_to_string(self.root.join("state/sessions.json")).unwrap_or_default()
    }

    fn stamp(&self) -> String {
        std::fs::read_to_string(self.root.join("impl.log")).unwrap_or_default()
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn a_group_verb_with_no_sub_verb_reaps_what_a_dead_session_left_before_it_prints_its_usage() {
    let _every = frozen_said::every("session_group_reaps");
    for group in ["session", "media", "tab"] {
        let mut answers = Vec::new();
        for (name, bin) in [("rust", front())] {
            let w = World::new(&format!("{group}-{name}"));
            assert!(w.profile.is_dir() && !w.registry().contains("\"sessions\": {}"), "{group} {name}: the setup holds a dead session's record and directory");
            let (stdout, code) = w.run(&bin, &[group]);
            assert_eq!(code, 2, "{group} {name}: {stdout}");
            assert!(stdout.starts_with(&format!("usage: iris {group} [-h]")), "{group} {name}: {stdout}");
            // THE REAP HAPPENED: the record is dropped and its contained directory is removed, which the usage text could not show
            assert!(w.registry().contains("\"sessions\": {}"), "{group} {name}: the dead session's record was dropped: {}", w.registry());
            assert!(!w.profile.exists(), "{group} {name}: the directory it named was removed");
            if name == "rust" {
                assert_eq!(w.stamp(), "rust\n", "{group}: the front answered it, and says so");
            }
            answers.push((stdout, code, w.registry().contains("\"version\": 1")));
        }
        assert_eq!(format!("{:?}", answers[0]), frozen_said::text("session_group_reaps"), "the Rust outcome is the frozen Python's (recorded): {answers:?}");
    }
}

#[test]
fn a_parse_refusal_under_a_group_costs_nothing_and_reaps_nothing() {
    // argparse refuses inside `parse_args`, before `cli.main` reaps: the dead session's record and directory are still there afterwards, in both
    for (name, bin) in [("rust", front())] {
        let w = World::new(&format!("parse-{name}"));
        let (_, code) = w.run(&bin, &["session", "nope"]);
        assert_eq!(code, 2, "{name}");
        assert!(!w.registry().contains("\"sessions\": {}"), "{name}: a usage error reaps nothing: {}", w.registry());
        assert!(w.profile.is_dir(), "{name}: and removes nothing");
    }
}
