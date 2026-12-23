//! P8-30 review, security-auditor F1 and I2: the out-path door against an NTFS 8.3 short name and against an environment variable that is not UTF-8.
//!
//! F1. On a Windows volume mounted into WSL (`/mnt/c`) the kernel resolves `GIT~1` to the `.git` of the same directory, and neither `realpath` (an alias is
//! not a symlink) nor the descriptor's own path turns it back into the long name, so the sensitive-location list admitted `GIT~1/hooks/pre-commit` where
//! `.git/hooks/pre-commit` is refused. The frozen Python admits it too (a security fix is the one thing C-10 allows in it, and it is NOT made here: that
//! is the owner's call). The Rust door refuses a DIRECTORY component of that shape on the way to a destination outside the artifact root.
//!
//! These run on this box's ext4, where `GIT~1` is a plain directory: the test PLANTS the alias-shaped name in a private root, which is exactly what the
//! shape check judges (the door cannot ask the volume, so it judges the spelling). No drvfs is touched, and nothing is written outside the scratch
//! directory.
//!
//! I2. `IRIS_ARTIFACT_ROOT`, `HOME`, `IRIS_SESSIONS` and `XDG_STATE_HOME` that are SET to bytes that are not UTF-8 read as unset through `Env::get`, which
//! put the capture under the default root; the door now refuses by name.

mod common;

use std::collections::{HashMap, HashSet};
use std::fs;

use common::Scratch;
use iris_state::dirs::Env;
use iris_state::outpath::{sensitive_cause, Door};

const PNG: &[u8] = b"\x89PNG\r\n\x1a\nrest";

fn env_for(s: &Scratch) -> HashMap<String, String> {
    [("HOME", s.text("home")), ("IRIS_ARTIFACT_ROOT", s.text("root")), ("IRIS_SESSIONS", s.text("state/sessions.json"))].into_iter().map(|(k, v)| (k.to_string(), v)).collect()
}

fn plant(s: &Scratch, rel: &str) {
    fs::create_dir_all(s.path(rel)).unwrap();
}

#[test]
fn a_short_name_directory_on_the_way_out_of_the_root_is_refused_and_nothing_is_made() {
    let s = Scratch::new("alias");
    let env = env_for(&s);
    let door = Door::new(&env);
    for alias in ["GIT~1", "git~1", "PROGRA~1", "SSH~1", "GIT~12", "GIT~1.D", "a~9"] {
        plant(&s, &format!("work/{alias}/hooks"));
        let target = s.text(&format!("work/{alias}/hooks/pre-commit"));
        let why = door.write_out(&target, PNG, true, &[]).unwrap_or_else(|| panic!("{alias}: the write was admitted"));
        assert!(why.contains("persistence/execution location") && why.contains("an NTFS 8.3 short name (NAME~N)"), "{alias}: {why}");
        assert!(!s.path(&format!("work/{alias}/hooks/pre-commit")).exists(), "{alias}: a refused write leaves no file");
        assert!(door.out_refusal(&target, false, true, &[]).is_some(), "{alias}: the judgement alone says it too");
    }
    // a directory the door would CREATE on the way is not made either: the judgement comes before the mkdir
    let target = s.text("fresh/GIT~1/a/b/pre-commit");
    assert!(door.write_out(&target, PNG, true, &[]).is_some());
    assert!(!s.path("fresh").exists(), "nothing exists before the judgement has spoken");
}

#[test]
fn the_same_tree_without_the_alias_shape_is_written_so_the_refusal_is_the_shape_and_nothing_wider() {
    let s = Scratch::new("alias-control");
    let env = env_for(&s);
    let door = Door::new(&env);
    for dir in ["plain", "a~b", "tilde~", "~1", "x~1y", "has.dot~"] {
        plant(&s, &format!("work/{dir}/hooks"));
        let target = s.text(&format!("work/{dir}/hooks/shot.png"));
        assert_eq!(door.write_out(&target, PNG, true, &[]), None, "{dir}");
        assert_eq!(fs::read(&target).unwrap(), PNG, "{dir}");
    }
    // the FINAL component is not on the way: a new file may be called `shot~1.png`
    let target = s.text("work/plain/shot~1.png");
    assert_eq!(door.write_out(&target, PNG, true, &[]), None);
}

#[test]
fn a_link_to_a_short_name_directory_is_refused_by_its_real_form() {
    let s = Scratch::new("alias-link");
    let env = env_for(&s);
    let door = Door::new(&env);
    plant(&s, "work/GIT~1/hooks");
    std::os::unix::fs::symlink(s.path("work/GIT~1"), s.path("work/innocent")).unwrap();
    let why = door.write_out(&s.text("work/innocent/hooks/pre-commit"), PNG, true, &[]).expect("a link into an alias is refused");
    assert!(why.contains("an NTFS 8.3 short name"), "{why}");
    assert!(!s.path("work/GIT~1/hooks/pre-commit").exists());
}

#[test]
fn inside_the_artifact_root_a_short_name_is_the_roots_own_business() {
    let s = Scratch::new("alias-root");
    let env = env_for(&s);
    let door = Door::new(&env);
    assert_eq!(door.write_out("a~1/shot.png", PNG, false, &[]), None, "a contained write is never judged against the sensitive list");
    assert_eq!(fs::read(s.path("root/a~1/shot.png")).unwrap(), PNG);
}

#[test]
fn the_humans_lift_still_lifts_it() {
    let s = Scratch::new("alias-lift");
    let mut env = env_for(&s);
    env.insert("IRIS_ALLOW_SENSITIVE_OUT".to_string(), "1".to_string());
    let door = Door::new(&env);
    plant(&s, "work/GIT~1/hooks");
    assert_eq!(door.write_out(&s.text("work/GIT~1/hooks/shot.png"), PNG, true, &[]), None);
}

#[test]
fn the_judgement_by_text_names_the_shape_for_a_file_and_for_a_directory() {
    let homes = vec!["/home/me".to_string()];
    let cause = |p: &str, dir: bool| sensitive_cause(p, dir, &homes);
    assert!(cause("/mnt/c/Users/me/repo/GIT~1/hooks/pre-commit", false).is_some_and(|c| c.contains("8.3 short name")));
    assert!(cause("/mnt/c/Users/me/repo/GIT~1", true).is_some(), "a directory's own last component is on the way");
    assert_eq!(cause("/mnt/c/Users/me/repo/GIT~1", false), None, "a file's last component is not");
    assert_eq!(cause("/mnt/c/Users/me/repo/.git/hooks/pre-commit", false), Some("a .git path"), "the long name keeps its own cause, which comes first");
    assert_eq!(cause("/tmp/a~b/x.png", false), None);
}

/// An environment that can hold a variable that is not UTF-8, as `ProcessEnv` can.
struct Raw {
    set: HashMap<String, String>,
    not_utf8: HashSet<&'static str>,
}

impl Env for Raw {
    fn get(&self, name: &str) -> Option<String> {
        self.set.get(name).cloned()
    }

    fn not_unicode(&self, name: &str) -> bool {
        self.not_utf8.contains(name)
    }
}

#[test]
fn a_variable_that_is_not_utf8_is_refused_by_name_and_never_read_as_unset() {
    let s = Scratch::new("env-utf8");
    for (name, only_by_default) in [("IRIS_ARTIFACT_ROOT", false), ("HOME", false), ("IRIS_SESSIONS", true), ("XDG_STATE_HOME", true)] {
        // IRIS_ARTIFACT_ROOT unset (so the default root is derived from the state directory) for the two the default derivation reads
        let mut set = env_for(&s);
        if only_by_default {
            set.remove("IRIS_ARTIFACT_ROOT");
        }
        let raw = Raw { set, not_utf8: [name].into_iter().collect() };
        let door = Door::new(&raw);
        let why = door.write_out("shot.png", PNG, false, &[]).unwrap_or_else(|| panic!("{name}: the write was admitted"));
        assert!(why.contains(name) && why.contains("not UTF-8"), "{name}: {why}");
        assert!(door.artifact_root().is_err(), "{name}");
        assert!(!s.path("root/shot.png").exists() && !s.path("state").exists(), "{name}: nothing was written under any root");
    }
    // the same variables set to UTF-8 are used, and one that the derivation does not read does not matter
    let raw = Raw { set: env_for(&s), not_utf8: ["XDG_STATE_HOME"].into_iter().collect() };
    assert_eq!(Door::new(&raw).write_out("shot.png", PNG, false, &[]), None, "an unread variable is not refused");
    assert_eq!(fs::read(s.path("root/shot.png")).unwrap(), PNG);
}
