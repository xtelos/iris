//! `profiles`, `sessions`, `ports` and `flow validate` answered by Rust (P8-22), held to the frozen Python from outside.
//!
//! WHAT IS MEASURED (invariant I-10, the Rust half of `tests/test_state_write_free.py` for these four): each verb runs the SHIPPED
//! front binary with `HOME`, `TMPDIR`, the XDG directories and `IRIS_SESSIONS` pointed inside one private root, and the whole root
//! is listed before and after, every mode, size, and byte included. Nothing here touches the box's own iris state or config.
//!
//! WHAT IS COMPARED: the frozen Python's answer to each request is a RECORDING of it (`tests/data/frozen/verbs_native.json`, one run of the Python at the cutover, the `iris/` tree `c1b1bc7e`, not `f22224b` (`frozen_said::PROVENANCE`): its exit code,
//! stdout and stderr, with the private root written `$ROOT`), read through `frozen_said`. No Python runs here; a recording that is missing, or a call it does not hold, FAILS the test.
//!
//! ONE FINDING THE ROW'S WORDS DO NOT HOLD (`a_record_nothing_confirms_is_dropped_by_the_entry_reaper_exactly_as_the_python_drops_it`):
//! `cli.main` reaps on the way in for EVERY verb, so a registry holding a record whose process is gone is rewritten (and its lock
//! sidecar made) by `iris sessions` in the frozen Python too. The Rust does what the Python does; the write-free claim is about a
//! registry the reaper has nothing to do with, which is what the first tests pin.
#![cfg(unix)]

use std::collections::BTreeMap;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

mod frozen_said;

fn front() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_iris"))
}

struct Root {
    path: PathBuf,
}

impl Root {
    fn new(tag: &str) -> Root {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
        let path = std::env::temp_dir().join(format!("iris-verbs-{tag}-{}-{nanos:08x}", std::process::id()));
        for d in ["home", "tmp", "config/iris/profiles", "config/iris/flows", "state", "data"] {
            std::fs::create_dir_all(path.join(d)).unwrap();
        }
        // the guard (a format 2 file's powers) wants an owner-only profiles directory, whatever the umask of the box that runs this
        std::fs::set_permissions(path.join("config/iris/profiles"), std::fs::Permissions::from_mode(0o700)).unwrap();
        Root { path }
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.path.join(rel)
    }

    fn put(&self, rel: &str, body: &str, mode: u32) -> PathBuf {
        let at = self.p(rel);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(&at, body).unwrap();
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(mode)).unwrap();
        at
    }

    /// Every entry under the root with its kind, size, mode and a checksum of its bytes.
    fn snapshot(&self) -> BTreeMap<String, String> {
        fn walk(base: &Path, at: &Path, out: &mut BTreeMap<String, String>) {
            if let Ok(rd) = std::fs::read_dir(at) {
                for e in rd.flatten() {
                    let p = e.path();
                    let m = std::fs::symlink_metadata(&p).unwrap();
                    let sum: u64 = if m.is_file() { std::fs::read(&p).unwrap().iter().fold(1469598103934665603u64, |h, b| (h ^ u64::from(*b)).wrapping_mul(1099511628211)) } else { 0 };
                    out.insert(p.strip_prefix(base).unwrap().to_string_lossy().into_owned(), format!("{:o} {} {sum}", m.mode(), m.len()));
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

    fn command(&self, bin: &Path) -> Command {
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
            .env("IRIS_CHROME", "/nonexistent")
            .env("PYTHONDONTWRITEBYTECODE", "1");
        cmd
    }

    fn rust(&self, args: &[&str]) -> Output {
        self.command(&front()).args(args).output().expect("the front did not start")
    }

}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn text(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

/// The two profile files a sandbox needs to resolve against: a guarded REMOTE one (`remote-demo`, the only kind a sandbox may copy) and a local one (`demo`, which it refuses by name).
fn sandbox_bases(root: &Root) {
    root.put(
        "config/iris/profiles/remote-demo.json",
        "{\"format\": 2, \"name\": \"remote-demo\", \"port\": 443, \"routes\": [\"/app/\"], \"scheme\": \"https\", \"host\": \"remote-demo.example.test\", \"remote\": true}",
        0o600,
    );
    root.put("config/iris/profiles/demo.json", "{\"format\": 1, \"name\": \"demo\", \"port\": 43020, \"routes\": [\"/\"]}", 0o600);
}

const LEARNED_BY_THE_PYTHON: &str = "{\n  \"format\": 1,\n  \"name\": \"learned\",\n  \"port\": 43123,\n  \"routes\": [\n    \"/\",\n    \"/about\",\n    \"#/graph\"\n  ],\n  \"canvas_routes\": [\n    \"#/graph\"\n  ],\n  \"settle\": 2.5\n}";
const PLAIN_BY_THE_PYTHON: &str = "{\n  \"format\": 1,\n  \"name\": \"plain\",\n  \"port\": 43124,\n  \"routes\": [\n    \"/\"\n  ]\n}";

/// What `iris learn --write` writes, as the frozen Python's own writer (`cli._learn_write`) wrote it at the cutover (the `iris/` tree `c1b1bc7e`, not `f22224b` (`frozen_said::PROVENANCE`)): a mode-0600 file named for its profile, laid down in the
/// root's own config directory.
fn learn_write(root: &Root, name: &str, document: &str) {
    root.put(&format!("config/iris/profiles/{name}.json"), document, 0o600);
}

fn norm(t: String, root: &Root) -> String {
    t.replace(root.path.to_str().unwrap(), "$ROOT")
}

/// The frozen Python's recorded answer to the next request of this test (its private root as `$ROOT`, the boot id as `$BOOT`).
fn the_pythons_answer() -> frozen_said::Said {
    frozen_said::said("verbs_native", &[("$BOOT", &boot_id())])
}

/// The registry the frozen Python left behind the request just before it, as `stdout`, and `lock` in `stderr` when it made the lock sidecar.
fn the_pythons_registry() -> frozen_said::Said {
    frozen_said::said("verbs_native", &[])
}

/// The one place a recorded answer depends on the LENGTH of the root it was recorded in: the frozen `profiles._q(str(e), limit=80)` cuts the OS error of a sandboxes file that is a directory at 80
/// characters and says `...(+N chars)`, and the root's own length decides where. The recording was made in a root of `RECORDED_ROOT_LEN` characters (its cut kept `.../config/iris/` and dropped
/// the 15 of `sandboxes.json'`); a root with another length (a pid with one more digit, a longer TMPDIR) cuts elsewhere on both sides, so the recorded cut is checked to be exactly the 80-character
/// rule at the recorded length, and then moved to this run's length by the same rule. Any other recorded answer is returned as it is.
fn refit_cut(recorded: &str, root: &Root) -> String {
    const RECORDED_ROOT_LEN: usize = 39;
    const SHOWN: &str = "[Errno 21] Is a directory: '$ROOT/config/iris/...(+15 chars)";
    let cut = |detail: &str| -> String {
        let n = detail.chars().count();
        if n > 80 { format!("{}...(+{} chars)", detail.chars().take(80).collect::<String>(), n - 80) } else { detail.to_string() }
    };
    if !recorded.contains(SHOWN) {
        return recorded.to_string();
    }
    let at = |r: &str| format!("[Errno 21] Is a directory: '{r}/config/iris/sandboxes.json'");
    let fake = "x".repeat(RECORDED_ROOT_LEN);
    assert_eq!(cut(&at(&fake)).replace(&fake, "$ROOT"), SHOWN, "the recorded cut is the 80-character rule at the recorded root length");
    let here = root.path.to_str().unwrap();
    recorded.replace(SHOWN, &cut(&at(here)).replace(here, "$ROOT"))
}

/// Run `args` on the Rust front in a private root (laid out by `setup`) and compare it with what the frozen Python answered to the same request on its own root: exit code, stdout and stderr, the
/// root's path named `$ROOT` on this side. `subs` names this run's spellings of what the recording holds as placeholders.
fn same_subs(args: &[&str], setup: impl Fn(&Root), subs: &[(&str, &str)]) {
    let rs = Root::new("same-rs");
    setup(&rs);
    let r = rs.rust(args);
    let p = frozen_said::said("verbs_native", subs);
    assert_eq!(r.status.code(), p.code, "{args:?}: exit");
    assert_eq!(norm(text(&r), &rs), refit_cut(&p.stdout, &rs), "{args:?}: stdout");
    assert_eq!(norm(String::from_utf8_lossy(&r.stderr).into_owned(), &rs), p.stderr, "{args:?}: stderr");
}

fn same(args: &[&str], setup: impl Fn(&Root)) {
    same_subs(args, setup, &[]);
}

fn boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap().trim().to_string()
}

const FLOW: &str = "{\"format\": 3, \"header\": {}, \"steps\": [{\"kind\": \"act\", \"verb\": \"click\", \"locator\": {\"role\": \"button\", \"name\": \"Go\"}}]}";

fn four_verbs() -> Vec<Vec<&'static str>> {
    vec![
        vec!["profiles", "--json"],
        vec!["profiles"],
        vec!["profiles", "--repo", "mine", "--json"],
        vec!["profiles", "--repo", "mine@p5", "--json"],
        vec!["sessions", "--json"],
        vec!["sessions"],
        vec!["ports", "1", "--json"],
        vec!["ports", "99999999999999999999"],
        vec!["flow", "validate", "ro.json", "--json"],
        vec!["flow", "validate", "ro.json"],
        vec!["flow", "validate", "nope.json", "--json"],
    ]
}

// ---------------------------------------------------------------------------------------------------------------------
// the write-free measurement, for each of the four
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn each_of_the_four_writes_nothing_on_a_root_with_state_in_it() {
    let root = Root::new("write-free");
    root.put("config/iris/flows/ro.json", FLOW, 0o600);
    root.put("config/iris/profiles/mine.json", "{\"format\": 1, \"name\": \"mine\", \"port\": 43001, \"routes\": [\"/\"]}", 0o600);
    root.put("config/iris/profiles/bad.json", "{ not json", 0o600);
    root.put("state/servers.json", "{ not json", 0o600);
    let before = root.snapshot();
    for args in four_verbs() {
        let out = root.rust(&args);
        assert!(out.status.code().is_some(), "{args:?} died: {}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(root.snapshot(), before, "{args:?} changed something under the private root");
        assert!(!root.p("state/sessions.json.lock").exists(), "{args:?} made the sessions lock");
        assert!(!root.p("state/slots").exists() && !root.p("state/artifacts").exists(), "{args:?} made the slot or artifact directory");
    }
}

#[test]
fn sessions_writes_nothing_on_a_missing_state_directory_and_makes_none() {
    let root = Root::new("write-free-missing");
    let missing = root.p("state/not-yet/sessions.json");
    let before = root.snapshot();
    let out = root.command(&front()).env("IRIS_SESSIONS", &missing).args(["sessions", "--json"]).output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(root.snapshot(), before);
    assert!(!root.p("state/not-yet").exists(), "sessions made the state directory");
}

#[test]
fn sessions_leaves_a_registry_the_reaper_cannot_act_on_alone_and_makes_no_lock_file() {
    // each of these is a file the reaper must not act on, so each is also a file `sessions` must not touch: another boot's, a
    // newer format, one that is not JSON
    let record = "{\"artifact_dir\": \"/x/a\", \"blackhole\": true, \"deadline\": 1.0, \"exe\": \"/x/chrome\", \"holder\": null, \"opened_at\": 1.0, \"pgid\": 4194311, \"pid\": 4194311, \"starttime\": 1, \"ttl\": 600, \"url\": \"http://localhost:1/\", \"user_data_dir\": \"/x/iris-session-a\"}";
    let bodies = [
        format!("{{\"boot_id\": \"00000000-0000-0000-0000-000000000000\", \"sessions\": {{\"s1\": {record}}}}}"),
        format!("{{\"boot_id\": \"{}\", \"version\": 99, \"sessions\": {{\"s1\": {record}}}}}", boot_id()),
        "{ not json".to_string(),
    ];
    for body in bodies {
        let root = Root::new("write-free-fallback");
        root.put("state/sessions.json", &body, 0o600);
        let before = root.snapshot();
        let out = root.rust(&["sessions", "--json"]);
        assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(root.snapshot(), before, "sessions rewrote a registry it cannot act on: {body}");
        assert!(!root.p("state/sessions.json.lock").exists(), "sessions made the lock for a registry it cannot act on: {body}");
    }
}


// ---------------------------------------------------------------------------------------------------------------------
// equal to the Python, byte for byte
// ---------------------------------------------------------------------------------------------------------------------






/// The shipped front copied to a directory with no iris tree above it, so it finds no checkout.
fn homeless_front(root: &Root) -> PathBuf {
    let at = root.p("elsewhere/iris");
    std::fs::create_dir_all(at.parent().unwrap()).unwrap();
    std::fs::copy(front(), &at).unwrap();
    std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o755)).unwrap();
    at
}

#[test]
fn a_front_with_no_checkout_never_reads_flows_from_the_working_directory() {
    let root = Root::new("homeless");
    let bin = homeless_front(&root);
    assert!(!{
        let mut d = bin.clone();
        let mut found = false;
        while d.pop() {
            found |= d.join("bin/iris").is_file();
        }
        found
    });
    // a valid flow planted where a careless resolution would look: ./flows/evil.json under the cwd
    let cwd = root.p("cwd");
    std::fs::create_dir_all(cwd.join("flows")).unwrap();
    std::fs::write(cwd.join("flows/evil.json"), FLOW).unwrap();
    root.put("config/iris/flows/held.json", FLOW, 0o600);
    let before = root.snapshot();
    let out = root.command(&bin).current_dir(&cwd).args(["flow", "validate", "evil.json", "--json"]).output().unwrap();
    assert!(!text(&out).contains("\"valid\""), "the planted flow validated: {}", text(&out));
    assert_eq!(out.status.code(), Some(1));
    // since the cutover there is no second root: the name resolves in the config directory only, where it is not, so it is `unreadable` (and never read from the working directory)
    let shown = text(&out);
    assert!(shown.contains("\"state\": \"unreadable\"") && shown.contains("evil.json") && shown.contains("No such file or directory"), "{shown}");
    assert!(!shown.contains("no-checkout"), "the refusal is gone with the fallback: {shown}");
    assert_eq!(root.snapshot(), before, "a refusal writes nothing");
    // what the config directory holds, and an absolute path, are still answered: neither needs the checkout
    let held = root.command(&bin).current_dir(&cwd).args(["flow", "validate", "held.json", "--json"]).output().unwrap();
    assert!(text(&held).contains("\"state\": \"valid\"") && held.status.code() == Some(0), "{}", text(&held));
    let abs = cwd.join("flows/evil.json");
    let by_path = root.command(&bin).current_dir(&cwd).args(["flow", "validate", abs.to_str().unwrap(), "--json"]).output().unwrap();
    assert!(text(&by_path).contains("\"state\": \"valid\""), "an absolute path is the caller's own choice: {}", text(&by_path));
}




// ---------------------------------------------------------------------------------------------------------------------
// the stamp: who answered
// ---------------------------------------------------------------------------------------------------------------------

fn stamped(root: &Root, args: &[&str]) -> (Option<String>, Output) {
    let log = root.p("impl.log");
    let _ = std::fs::remove_file(&log);
    let out = root.command(&front()).env("IRIS_IMPL_LOG", &log).args(args).output().unwrap();
    (std::fs::read_to_string(&log).ok().map(|s| s.trim().to_string()), out)
}

#[test]
fn the_four_are_stamped_rust_and_every_flag_set_the_table_does_not_cover_is_stamped_python() {
    let root = Root::new("stamp");
    root.put("config/iris/flows/ro.json", FLOW, 0o600);
    root.put("config/iris/profiles/mine.json", "{\"format\": 1, \"name\": \"mine\", \"port\": 43001, \"routes\": [\"/\"]}", 0o600);
    for args in [vec!["profiles", "--json"], vec!["profiles", "--repo", "mine", "--json"], vec!["sessions", "--json"], vec!["ports", "1", "--json"], vec!["flow", "validate", "ro.json", "--json"], vec!["flow", "validate", "ro.json", "--session", "s1", "--route", "/", "--outside-root"]] {
        let (stamp, out) = stamped(&root, &args);
        assert_eq!(stamp.as_deref(), Some("rust"), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }
    // (`flow save`, `flow run` and `-h` go whole to Python and are stamped so: that is `route.rs`'s table test and the conformance
    // replay's `flow` cases. This binary cannot hand over here, because the gate builds the tests with their target directory outside
    // the tree, where the front finds no `bin/iris` by layout and refuses to guess.)
    // a usage error is the front's own answer (exit 2) and stamped rust
    let (stamp, out) = stamped(&root, &["ports", "nan"]);
    assert_eq!((stamp.as_deref(), out.status.code()), (Some("rust"), Some(2)));
    // the three-argument usage error under `flow` is the parser's whichever action
    let (stamp, out) = stamped(&root, &["flow", "validate"]);
    assert_eq!((stamp.as_deref(), out.status.code()), (Some("rust"), Some(2)));
}

// ---------------------------------------------------------------------------------------------------------------------
// the answers the frozen Python gave, recorded (restored from the deleted live comparisons)
// ---------------------------------------------------------------------------------------------------------------------

#[test]
fn a_record_nothing_confirms_is_dropped_by_the_entry_reaper_exactly_as_the_frozen_python_dropped_it() {
    let _every = frozen_said::every("verbs_native");
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs_f64();
    for (tag, deadline) in [("expired", now - 100.0), ("unexpired", now + 1000.0)] {
        let body = format!(
            "{{\"boot_id\": \"{}\", \"sessions\": {{\"s1\": {{\"artifact_dir\": \"/nonexistent/a\", \"blackhole\": true, \"deadline\": {deadline}, \"exe\": \"/nonexistent/chrome\", \"holder\": null, \"opened_at\": 1.0, \"pgid\": 4194311, \"pid\": 4194311, \"starttime\": 1, \"ttl\": 600, \"url\": \"http://localhost:1/\", \"user_data_dir\": \"/nonexistent/iris-session-a\"}}}}}}",
            boot_id()
        );
        let rs = Root::new("dead-rs");
        rs.put("state/sessions.json", &body, 0o600);
        let r = rs.rust(&["sessions", "--json"]);
        let p = the_pythons_answer();
        assert_eq!(r.status.code(), p.code, "{tag}");
        // everything but the registry's own path is the same document
        assert_eq!(norm(text(&r), &rs), p.stdout, "{tag}");
        let registry = |root: &Root| std::fs::read_to_string(root.p("state/sessions.json")).unwrap();
        let left = the_pythons_registry();
        assert_eq!(registry(&rs).replace(&boot_id(), "$BOOT"), left.stdout, "{tag}: the registry each left behind");
        assert!(registry(&rs).contains("\"sessions\": {}"), "{tag}: the record nothing confirms is gone: {}", registry(&rs));
        // the lock sidecar: made by the Python's reaper, so made by the Rust's
        assert_eq!(rs.p("state/sessions.json.lock").exists(), left.stderr == "lock", "{tag}");
    }
}

#[test]
fn a_profile_file_written_by_iris_learn_write_is_read_as_the_frozen_python_read_it() {
    let _every = frozen_said::every("verbs_native");
    let setup = |root: &Root| {
        learn_write(root, "learned", LEARNED_BY_THE_PYTHON);
        learn_write(root, "plain", PLAIN_BY_THE_PYTHON);
    };
    for args in [vec!["profiles", "--repo", "learned", "--json"], vec!["profiles", "--repo", "plain", "--json"], vec!["profiles", "--json"], vec!["profiles"], vec!["profiles", "--repo", "learned"]] {
        same(&args, setup);
    }
    // and it is a mode-0600 file named for its profile, as `learn --write` leaves it (the frozen writer's own file, laid down here with the same mode)
    let root = Root::new("learned-mode");
    setup(&root);
    let meta = std::fs::metadata(root.p("config/iris/profiles/learned.json")).unwrap();
    assert_eq!(meta.mode() & 0o777, 0o600);
}

#[test]
fn every_refused_profile_file_is_refused_and_listed_as_the_frozen_python_did() {
    let _every = frozen_said::every("verbs_native");
    let setup = |root: &Root| {
        let dir = "config/iris/profiles";
        root.put(&format!("{dir}/good.json"), "{\"format\": 1, \"name\": \"good\", \"port\": 43001, \"routes\": [\"/\"]}", 0o600);
        root.put(&format!("{dir}/wide.json"), "{\"format\": 1, \"name\": \"wide\", \"port\": 43002, \"routes\": [\"/\"]}", 0o666);
        root.put(&format!("{dir}/notjson.json"), "{ not json", 0o600);
        root.put(&format!("{dir}/mismatch.json"), "{\"format\": 1, \"name\": \"other\", \"port\": 43003}", 0o600);
        root.put(&format!("{dir}/nan.json"), "{\"format\": 1, \"name\": \"nan\", \"port\": 43004, \"settle\": NaN}", 0o600);
        root.put(&format!("{dir}/dup.json"), "{\"format\": 1, \"name\": \"dup\", \"port\": 43005, \"port\": 43006}", 0o600);
        root.put(&format!("{dir}/remote.json"), "{\"format\": 1, \"name\": \"REMOTE-DEMO\", \"port\": 43007}", 0o600);
        root.put(&format!("{dir}/startkey.json"), "{\"format\": 1, \"name\": \"startkey\", \"port\": 43008, \"start\": \"npm run dev\"}", 0o600);
        root.put(&format!("{dir}/badready.json"), "{\"format\": 1, \"name\": \"badready\", \"port\": 43009, \"routes\": [\"/a\"], \"ready\": {\"role\": \"nonsense\", \"name\": \"x\"}}", 0o600);
        root.put(&format!("{dir}/shadowed.json"), "{\"format\": 1, \"name\": \"shadowed\", \"port\": 43010, \"routes\": [\"#only\"], \"allow_hosts\": [\"localhost\"]}", 0o600);
        root.put(&format!("{dir}/format2.json"), "{\"format\": 2, \"name\": \"format2\", \"port\": 43011}", 0o600);
        root.put(&format!("{dir}/rich.json"), "{\"format\": 1, \"name\": \"rich\", \"port\": 43012, \"routes\": [\"/\", \"/a\", \"#h\"], \"canvas_routes\": [\"/a\"], \"settle\": 3, \"aliases\": [[\"/\", \"/a\"]], \"ready\": {\"role\": \"button\", \"name\": \"Go\", \"nth\": 1}, \"ready_by_route\": {\"/a\": {\"text\": \"hello\"}, \"#h\": {\"role\": \"link\", \"name\": \"Home\"}}, \"ready_timeout\": 7, \"states\": [{\"name\": \"open\", \"route\": \"/a\", \"flow\": \"x.json\"}], \"recur\": true, \"a11y\": true}", 0o600);
        let link = root.p(&format!("{dir}/linked.json"));
        symlink(root.p(&format!("{dir}/good.json")), link).unwrap();
        root.put(&format!("{dir}/Bad Name.json"), "{}", 0o600);
        root.put(&format!("{dir}/readme.txt"), "not a profile file", 0o600);
    };
    for args in [
        vec!["profiles", "--json"],
        vec!["profiles"],
        vec!["profiles", "--repo", "wide", "--json"],
        vec!["profiles", "--repo", "notjson", "--json"],
        vec!["profiles", "--repo", "mismatch", "--json"],
        vec!["profiles", "--repo", "nan", "--json"],
        vec!["profiles", "--repo", "dup", "--json"],
        vec!["profiles", "--repo", "remote", "--json"],
        vec!["profiles", "--repo", "startkey", "--json"],
        vec!["profiles", "--repo", "badready", "--json"],
        vec!["profiles", "--repo", "shadowed", "--json"],
        vec!["profiles", "--repo", "format2", "--json"],
        vec!["profiles", "--repo", "rich", "--json"],
        vec!["profiles", "--repo", "linked", "--json"],
        vec!["profiles", "--repo", "good", "--json"],
        vec!["profiles", "--repo", "", "--json"],
        vec!["profiles", "--repo", "unknown@thing", "--json"],
    ] {
        same(&args, setup);
    }
}

#[test]
fn sandboxes_are_listed_and_refused_as_the_frozen_python_did() {
    let _every = frozen_said::every("verbs_native");
    let setup = |root: &Root| {
        let ca = root.put("config/ca.crt", "not a certificate\n", 0o600);
        let ca = ca.to_str().unwrap().to_string();
        let spki = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        let doc = format!(
            "{{\"p5\": {{\"base\": \"remote-demo\", \"port\": 18443, \"connect\": \"127.0.0.1\", \"ca_file\": \"{ca}\", \"spki\": \"{spki}\"}}, \"v6\": {{\"base\": \"remote-demo\", \"port\": 18444, \"connect\": \"::1\", \"ca_file\": \"{ca}\", \"spki\": \"{spki}\"}}, \"badport\": {{\"base\": \"remote-demo\", \"port\": 443, \"ca_file\": \"{ca}\", \"spki\": \"{spki}\"}}, \"badspki\": {{\"base\": \"remote-demo\", \"port\": 18445, \"ca_file\": \"{ca}\", \"spki\": \"AAAA\"}}, \"nonloop\": {{\"base\": \"remote-demo\", \"port\": 18446, \"connect\": \"10.0.0.1\", \"ca_file\": \"{ca}\", \"spki\": \"{spki}\"}}, \"local\": {{\"base\": \"demo\", \"port\": 18447, \"ca_file\": \"{ca}\", \"spki\": \"{spki}\"}}, \"noca\": {{\"base\": \"remote-demo\", \"port\": 18448, \"ca_file\": \"/nonexistent/ca\", \"spki\": \"{spki}\"}}, \"dot.name\": {{\"base\": \"remote-demo\", \"port\": 18449, \"ca_file\": \"{ca}\", \"spki\": \"{spki}\"}}, \"notobj\": 5, \"missing\": {{\"base\": \"remote-demo\"}}, \"wrongbase\": {{\"base\": \"demo\", \"port\": 18450, \"ca_file\": \"{ca}\", \"spki\": \"{spki}\"}}}}"
        );
        root.put("config/iris/sandboxes.json", &doc, 0o600);
        sandbox_bases(root);
    };
    for args in [
        vec!["profiles", "--json"],
        vec!["profiles"],
        vec!["profiles", "--repo", "remote-demo@p5", "--json"],
        vec!["profiles", "--repo", "remote-demo@v6", "--json"],
        vec!["profiles", "--repo", "remote-demo@badport", "--json"],
        vec!["profiles", "--repo", "remote-demo@badspki", "--json"],
        vec!["profiles", "--repo", "remote-demo@nonloop", "--json"],
        vec!["profiles", "--repo", "remote-demo@noca", "--json"],
        vec!["profiles", "--repo", "remote-demo@missing", "--json"],
        vec!["profiles", "--repo", "remote-demo@notobj", "--json"],
        vec!["profiles", "--repo", "remote-demo@wrongbase", "--json"],
        vec!["profiles", "--repo", "remote-demo@nothere", "--json"],
        vec!["profiles", "--repo", "remote-demo@dot.name", "--json"],
        vec!["profiles", "--repo", "demo@p5", "--json"],
        vec!["profiles", "--repo", "nobase@p5", "--json"],
    ] {
        same(&args, setup);
    }
    // a sandboxes file that is not an object, not JSON, not UTF-8 or a directory
    for (tag, bytes) in [("list", b"[]".to_vec()), ("notjson", b"{ nope".to_vec()), ("nan", b"{\"p\": NaN}".to_vec()), ("bom", b"\xef\xbb\xbf{}".to_vec()), ("latin1", b"{\"p\": \"\xe9\"}".to_vec()), ("crlf", b"{\r\n \"p\": 1,\r\n}".to_vec())] {
        let setup = |root: &Root| {
            std::fs::write(root.p("config/iris/sandboxes.json"), &bytes).unwrap();
            sandbox_bases(root);
        };
        let _ = tag;
        same(&["profiles", "--json"], setup);
        same(&["profiles", "--repo", "remote-demo@p5", "--json"], setup);
    }
    same(&["profiles", "--repo", "remote-demo@p5", "--json"], |root: &Root| {
        std::fs::create_dir_all(root.p("config/iris/sandboxes.json")).unwrap();
        sandbox_bases(root);
    });
}

#[test]
fn flow_validate_is_equal_to_the_frozen_pythons_answer_on_files_it_reads_and_refuses() {
    let _every = frozen_said::every("verbs_native");
    let docs: Vec<(&str, Vec<u8>)> = vec![
        ("ok", FLOW.as_bytes().to_vec()),
        ("typo", b"{\"format\": 2, \"steps\": [{\"dwel\": 3, \"kind\": \"act\", \"verb\": \"click\"}]}".to_vec()),
        ("future", b"{\"format\": 99, \"steps\": []}".to_vec()),
        ("lonely", b"{\"format\": 3, \"steps\": [{\"kind\": \"\\ud800\\ud83d\"}]}".to_vec()),
        ("sur_key", b"{\"format\": 3, \"steps\": [{\"kind\": \"act\", \"\\udc00\": 1, \"verb\": \"click\"}]}".to_vec()),
        ("bom", b"\xef\xbb\xbf{\"format\": 3, \"steps\": []}".to_vec()),
        ("utf16", {
            let mut v = vec![0xFF, 0xFE];
            for u in "{\"format\": 3, \"steps\": []}".encode_utf16() {
                v.extend_from_slice(&u.to_le_bytes());
            }
            v
        }),
        ("latin1", b"{\"format\": 3, \"steps\": [], \"x\": \"\xe9\"}".to_vec()),
        ("empty", Vec::new()),
        ("list", b"[]".to_vec()),
        ("nonsteps", b"{\"format\": 3, \"steps\": 5}".to_vec()),
        ("device", b"{\"format\": 3, \"header\": {\"device\": \"toaster\"}, \"steps\": []}".to_vec()),
        ("pace", b"{\"format\": 3, \"steps\": [{\"kind\": \"pause\", \"seconds\": 2, \"at\": 1, \"pace\": 3}, {\"kind\": \"pause\", \"at\": 4}, {\"kind\": \"pause\", \"at\": 9.5}]}".to_vec()),
    ];
    for (name, bytes) in &docs {
        let setup = |root: &Root| {
            std::fs::write(root.p(&format!("config/iris/flows/{name}.json")), bytes).unwrap();
        };
        let file = format!("{name}.json");
        same(&["flow", "validate", file.as_str(), "--json"], setup);
        same(&["flow", "validate", file.as_str()], setup);
    }
    for path in ["../escape.json", "a/../../b.json", "/nonexistent/x.json", "/dev/null", "/dev/zero", "", "."] {
        same(&["flow", "validate", path, "--json"], |_| ());
    }
    // (a name the config directory does not hold was looked for in the CHECKOUT's `flows/`, the Python's second root, which only a front that sat in a checkout could search; the shipped
    // front searches its built-in flows instead, the next test)
}

#[test]
fn the_nesting_depth_the_decoder_refuses_is_the_frozen_pythons_for_a_container_end_and_a_scalar_end() {
    let _every = frozen_said::every("verbs_native");
    // the interpreter's recursion limit is what stops `json.loads`: 990 nested lists beside a flow's own keys load and 991 do not, and a
    // document that ends in a scalar spends one more level. The boundary was measured on this box through the real CLI.
    for depth in [988usize, 989, 990, 991, 992] {
        for (tag, inner) in [("empty", ""), ("scalar", "1"), ("string", "\"s\""), ("object", "{}")] {
            let body = format!("{{\"format\": 3, \"steps\": [], \"x\": {}{inner}{}}}", "[".repeat(depth), "]".repeat(depth));
            let setup = |root: &Root| {
                std::fs::write(root.p("config/iris/flows/deep.json"), &body).unwrap();
            };
            let _ = tag;
            same(&["flow", "validate", "deep.json", "--json"], setup);
        }
        // the same lists INSIDE a step (a key, a locator's name, a kind): the Python answers at every depth the decoder reads, and says
        // `unreadable` past its limit; no `RecursionError` comes first (measured, docs/gotchas/act-check-flow.md)
        for shape in ["\"x\": LIST", "\"locator\": {\"role\": \"button\", \"name\": LIST}", "\"id\": LIST"] {
            let list = format!("{}{}", "[".repeat(depth - 2), "]".repeat(depth - 2));
            let body = format!("{{\"format\": 3, \"steps\": [{{\"kind\": \"act\", \"verb\": \"click\", {}}}]}}", shape.replace("LIST", &list));
            let setup = |root: &Root| {
                std::fs::write(root.p("config/iris/flows/deep.json"), &body).unwrap();
            };
            same(&["flow", "validate", "deep.json", "--json"], setup);
            same(&["flow", "validate", "deep.json"], setup);
        }
    }
}

#[test]
fn ports_lists_a_real_listener_as_the_frozen_python_did() {
    let _every = frozen_said::every("verbs_native");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let pid = std::process::id().to_string();
    for args in [vec!["ports", port.as_str(), "--json"], vec!["ports", port.as_str()], vec!["ports", "65535", "--json"], vec!["ports", "-1", "--json"], vec!["ports", " 12_3 ", "--json"], vec!["ports", "+7", "--json"]] {
        if args[1] == "-1" {
            // THE ONE ANSWER THIS TEST NO LONGER HOLDS EQUAL: the frozen Python handed `-1` to `lsof`, which rejects it with status 1, and printed `free` for a value that is
            // not a port. The recorded answer is still asked for (the keys count calls) and is still `free`; the Rust refuses (`ports_outside_one_to_65535_are_refused_before_lsof_is_asked_and_never_free`).
            let said = frozen_said::said("verbs_native", &[]);
            assert!(said.stdout.contains("\"state\": \"free\""), "the recording of -1 is no longer the frozen `free`: {}", said.stdout);
            continue;
        }
        same_subs(&args, |_| (), &[("$PORT", port.as_str()), ("$PID", pid.as_str())]);
    }
    let root = Root::new("ports");
    let out = root.rust(&["ports", port.as_str(), "--json"]);
    let t = text(&out);
    assert!(t.contains("\"state\": \"in-use\"") && t.contains(&format!("\"port\": {port}")), "{t}");
    assert!(t.contains(&std::process::id().to_string()), "this process holds the socket and must be listed: {t}");
    drop(listener);
}

/// A command in `root`'s private world whose `PATH` is an EMPTY directory, so `lsof` cannot be started: the one case a port answer cannot be read.
fn without_lsof(root: &Root, bin: &Path) -> Command {
    let empty = root.p("empty-path");
    std::fs::create_dir_all(&empty).unwrap();
    let mut cmd = root.command(bin);
    cmd.env("PATH", &empty);
    assert!(Command::new("lsof").env("PATH", &empty).stdin(std::process::Stdio::null()).output().is_err(), "lsof is still reachable: the test would not be about its absence");
    cmd
}

/// A command in `root`'s private world whose `PATH` is one directory holding a `lsof` that is `script` (a shell body), so what `lsof` says is the test's to choose.
fn with_stub_lsof(root: &Root, bin: &Path, script: &str) -> Command {
    let dir = root.p("stub-path");
    std::fs::create_dir_all(&dir).unwrap();
    let at = dir.join("lsof");
    std::fs::write(&at, format!("#!/bin/sh\n{script}\n")).unwrap();
    std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut cmd = root.command(bin);
    cmd.env("PATH", &dir);
    cmd
}

/// A `/proc` of the test's own: `net/tcp` with one socket in `LISTEN` (state 0A) on `port` when `listening`, else only an established connection on it, and an empty `net/tcp6`.
fn fixture_proc(root: &Root, tag: &str, port: u16, listening: bool) -> PathBuf {
    let dir = root.p(tag);
    std::fs::create_dir_all(dir.join("net")).unwrap();
    let state = if listening { "0A" } else { "01" };
    let header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
    std::fs::write(dir.join("net/tcp"), format!("{header}   0: 0100007F:{port:04X} 00000000:0000 {state} 00000000:00000000 00:00000000 00000000   113        0 7311 1 0000000000000000 100 0 0 10 0\n")).unwrap();
    std::fs::write(dir.join("net/tcp6"), "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n").unwrap();
    dir
}

#[test]
fn ports_where_lsof_names_nobody_but_the_kernel_lists_a_listener_is_in_use_with_unknown_listeners_and_never_free() {
    // `lsof -ti` ends 1 with no output both for a port nobody holds and for a port held by a process it may not look at (another user's, a service, a
    // docker-published port, a hidepid /proc): measured with redis under another uid on :6379. The kernel's tables name no process but they do say a listener exists.
    let root = Root::new("ports-unseen");
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let held = fixture_proc(&root, "proc-held", port, true);
    let clear = fixture_proc(&root, "proc-clear", port, false);
    let p = port.to_string();
    for args in [vec!["ports", p.as_str(), "--json"], vec!["ports", p.as_str()]] {
        let out = with_stub_lsof(&root, &front(), "exit 1").env("IRIS_PROC_ROOT", &held).args(&args).output().expect("the front did not start");
        let t = text(&out);
        assert_eq!(out.status.code(), Some(0), "{args:?}: {t}");
        assert!(!t.contains("free"), "{args:?}: the kernel lists a listener on :{p} and the answer said the port is free: {t}");
        assert!(t.contains("in-use"), "{args:?}: {t}");
        assert!(t.contains("reason") && t.contains("could not name"), "{args:?}: {t}");
    }
    let json = with_stub_lsof(&root, &front(), "exit 1").env("IRIS_PROC_ROOT", &held).args(["ports", p.as_str(), "--json"]).output().unwrap();
    let t = text(&json);
    assert!(t.contains("\"listeners\": null"), "a holder nobody could name is not an empty list of holders: {t}");
    // THE CONTROL: the same `lsof` answer and a kernel with no listener on the port is the plain `free` (an established row on it does not count)
    let out = with_stub_lsof(&root, &front(), "exit 1").env("IRIS_PROC_ROOT", &clear).args(["ports", p.as_str(), "--json"]).output().unwrap();
    let t = text(&out);
    assert!(t.contains("\"state\": \"free\"") && t.contains("\"listeners\": []"), "{t}");
    // and a `lsof` that DID name the holder keeps naming it, whatever the kernel table says
    let out = with_stub_lsof(&root, &front(), "echo 4242").env("IRIS_PROC_ROOT", &held).args(["ports", p.as_str(), "--json"]).output().unwrap();
    let t = text(&out);
    assert!(t.contains("\"state\": \"in-use\"") && t.contains("4242"), "{t}");
}

#[test]
fn ports_outside_one_to_65535_are_refused_before_lsof_is_asked_and_never_free() {
    // `lsof -ti tcp:-1` (and :0, :65536, a huge number) is an argument error that ends 1 with nothing on stdout, which the old read took for "found none": `free`
    let root = Root::new("ports-range");
    let asked = root.p("lsof-was-asked");
    let script = format!("echo asked > {}\nexit 1", asked.display());
    for bad in ["-1", "0", "65536", "99999999999999999999", "-0", "4294967297"] {
        for json in [true, false] {
            let mut args = vec!["ports", bad];
            if json {
                args.push("--json");
            }
            let out = with_stub_lsof(&root, &front(), &script).args(&args).output().expect("the front did not start");
            let all = format!("{}{}", text(&out), String::from_utf8_lossy(&out.stderr));
            assert!(!all.contains("free"), "{args:?}: a value that is not a port was answered as free: {all}");
            assert_eq!(out.status.code(), Some(1), "{args:?}: {all}");
            assert!(String::from_utf8_lossy(&out.stderr).contains("1 to 65535"), "{args:?}: the refusal names the range: {all}");
            assert!(!asked.exists(), "{args:?}: lsof was spawned for a value that is not a port");
        }
    }
    // THE CONTROL: the edges of the range are asked about (so the check is not "refuse everything")
    for edge in ["1", "65535"] {
        let out = with_stub_lsof(&root, &front(), &script).args(["ports", edge, "--json"]).output().unwrap();
        assert_eq!(out.status.code(), Some(0), "{edge}: {}", text(&out));
        assert!(asked.exists(), "{edge}: lsof was not asked about a port in range");
        std::fs::remove_file(&asked).unwrap();
    }
}

#[test]
fn ports_with_no_lsof_is_unknown_with_a_reason_and_never_free_in_the_human_the_json_and_the_mcp_answer() {
    let root = Root::new("ports-nolsof");
    // a port nobody holds, so a `free` here can only be the unread one
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port().to_string()
    };
    let json = without_lsof(&root, &front()).args(["ports", port.as_str(), "--json"]).output().expect("the front did not start");
    let human = without_lsof(&root, &front()).args(["ports", port.as_str()]).output().expect("the front did not start");
    for (form, out) in [("json", &json), ("human", &human)] {
        let t = text(out);
        assert_eq!(out.status.code(), Some(0), "{form}: {t}");
        assert!(!t.contains("free"), "{form}: `lsof` could not run and the answer said the port is free: {t}");
        assert!(t.contains("unknown"), "{form}: {t}");
        assert!(t.contains("reason") && t.contains("could not be read"), "{form}: {t}");
    }
    let t = text(&json);
    assert!(t.contains("\"state\": \"unknown\"") && t.contains("\"listeners\": null"), "an unread port has no list of listeners, not an empty one: {t}");
    // the MCP tool is the same answer: `iris_ports` runs `ports PORT --json`
    let mut child = without_lsof(&root, &front()).arg("mcp").stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null()).spawn().expect("iris mcp");
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = std::io::BufReader::new(child.stdout.take().unwrap());
    let mut ask = |line: String| -> String {
        use std::io::{BufRead, Write};
        stdin.write_all(line.as_bytes()).unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
        let mut got = String::new();
        stdout.read_line(&mut got).unwrap();
        got
    };
    ask(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"ports","version":"1"}}}"#.to_string());
    let reply = ask(format!("{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{{\"name\":\"iris_ports\",\"arguments\":{{\"port\":{port}}}}}}}"));
    drop(stdin);
    let _ = child.wait();
    assert!(reply.contains("unknown") && !reply.contains("free"), "iris_ports said something else than the CLI over a port it could not read: {reply}");
    assert!(reply.contains("listeners") && reply.contains("null"), "{reply}");
}

#[test]
fn a_flow_name_resolves_in_the_config_directory_only_and_the_binary_ships_none() {
    let _every = frozen_said::every("verbs_native");
    // iris ships no flow (2026-12-18): a name is looked up in the config directory and nowhere else, so a name that looks like one a checkout once held is `unreadable`
    let bare = Root::new("no-builtin-flows");
    for name in ["demo-login.json", "reels/reel-demo.json", "./reels/../demo-login.json"] {
        let out = bare.rust(&["flow", "validate", name, "--json"]);
        assert_eq!(out.status.code(), Some(1), "{name}: {}", text(&out));
        assert!(text(&out).contains("\"state\": \"unreadable\"") && text(&out).contains("No such file or directory") && !text(&out).contains("iris-builtin"), "{name}: {}", text(&out));
    }
    // a file of the same name in the config directory is the one read, and the answer names that path (the frozen Python's answer for it, recorded)
    let setup = |root: &Root| {
        root.put("config/iris/flows/demo-login.json", "{\"format\": 99, \"steps\": []}", 0o600);
    };
    same(&["flow", "validate", "demo-login.json", "--json"], setup);
    let root = Root::new("config-first");
    setup(&root);
    assert!(text(&root.rust(&["flow", "validate", "demo-login.json", "--json"])).contains("\"state\": \"unreadable\""));
}

#[test]
fn profiles_ports_and_flow_validate_run_the_entry_reaper_as_the_frozen_python_did() {
    let _every = frozen_said::every("verbs_native");
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs_f64();
    let body = format!(
        "{{\"boot_id\": \"{}\", \"sessions\": {{\"s1\": {{\"artifact_dir\": \"/nonexistent/a\", \"blackhole\": true, \"deadline\": {}, \"exe\": \"/nonexistent/chrome\", \"holder\": null, \"opened_at\": 1.0, \"pgid\": 4194311, \"pid\": 4194311, \"starttime\": 1, \"ttl\": 600, \"url\": \"http://localhost:1/\", \"user_data_dir\": \"/nonexistent/iris-session-a\"}}}}}}",
        boot_id(),
        now - 100.0
    );
    for args in [vec!["profiles", "--json"], vec!["profiles", "--repo", "demo", "--json"], vec!["ports", "1", "--json"], vec!["flow", "validate", "ro.json", "--json"]] {
        let rs = Root::new("reap-rs");
        rs.put("config/iris/profiles/demo.json", "{\"format\": 1, \"name\": \"demo\", \"port\": 43020, \"routes\": [\"/\"]}", 0o600);
        rs.put("state/sessions.json", &body, 0o600);
        rs.put("config/iris/flows/ro.json", FLOW, 0o600);
        let r = rs.rust(&args);
        assert_eq!(r.status.code(), Some(0), "{args:?}: {}", String::from_utf8_lossy(&r.stderr));
        let _ = the_pythons_answer();
        let left = the_pythons_registry();
        let registry = |root: &Root| std::fs::read_to_string(root.p("state/sessions.json")).unwrap();
        assert!(left.stdout.contains("\"sessions\": {}"), "{args:?}: the frozen Python dropped the record");
        assert_eq!(registry(&rs).replace(&boot_id(), "$BOOT"), left.stdout, "{args:?}: the registry each left behind");
        assert!(rs.p("state/sessions.json.lock").exists() && left.stderr == "lock", "{args:?}: both make the lock");
    }
}
