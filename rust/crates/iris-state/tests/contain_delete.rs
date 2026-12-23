//! I-4 on a real file system: containment judged as text, the delete handed only the validated string, and a canary outside the
//! temp root that must survive every attack (P8-17 acceptance 4).
//!
//! Each attack builds the tree an attacker would, asks for a token, and where one is granted deletes with it. A canary file
//! lives in `ext/`, outside the temp root `tmp/`; after every test it is still there with its bytes.

mod common;

use std::fs;
use std::os::unix::fs::symlink;

use common::Scratch;
use iris_state::contain::{contain_artifact_dir, contain_profile_dir, remove_empty_artifact_dir, remove_profile_dir, ArtifactsRoot, Refusal, Removal, TempRoot};

struct World {
    s: Scratch,
    tmp: TempRoot,
}

const CANARY: &str = "canary: iris must never delete this file";

impl World {
    fn new(name: &str) -> World {
        let s = Scratch::new(name);
        fs::create_dir_all(s.path("tmp")).unwrap();
        fs::create_dir_all(s.path("ext/canary/sub")).unwrap();
        fs::write(s.path("ext/canary/precious.txt"), CANARY).unwrap();
        fs::write(s.path("ext/canary/sub/deep.txt"), CANARY).unwrap();
        let tmp = TempRoot::new(&s.text("tmp")).unwrap();
        World { s, tmp }
    }

    fn canary_intact(&self) {
        for f in ["ext/canary/precious.txt", "ext/canary/sub/deep.txt"] {
            assert_eq!(fs::read_to_string(self.s.path(f)).unwrap(), CANARY, "{f} survives");
        }
    }
}

#[test]
fn a_contained_profile_dir_is_removed_and_no_link_inside_it_is_followed() {
    let w = World::new("own");
    let dir = w.s.path("tmp/iris-session-own");
    fs::create_dir_all(dir.join("Default")).unwrap();
    fs::write(dir.join("Default/Preferences"), "{}").unwrap();
    symlink(w.s.path("ext/canary"), dir.join("escape-dir")).unwrap();
    symlink(w.s.path("ext/canary/precious.txt"), dir.join("escape-file")).unwrap();
    let token = contain_profile_dir(&w.s.text("tmp/iris-session-own"), &w.tmp).unwrap();
    assert_eq!(remove_profile_dir(&token), Removal::Removed);
    assert!(!dir.exists());
    w.canary_intact();
}

#[test]
fn a_profile_dir_that_is_a_symlink_is_left_alone_even_with_a_trailing_slash() {
    let w = World::new("link");
    let link = w.s.path("tmp/iris-session-evil");
    symlink(w.s.path("ext/canary"), &link).unwrap();
    let token = contain_profile_dir(&w.s.text("tmp/iris-session-evil"), &w.tmp).unwrap();
    assert_eq!(remove_profile_dir(&token), Removal::Kept);
    // the trailing slash is where a kernel follows the link: the token holds the string WITHOUT it, so the check sees the link
    let slashed = format!("{}/", w.s.text("tmp/iris-session-evil"));
    assert!(fs::symlink_metadata(&slashed).unwrap().is_dir(), "the hazard is real: `link/` is the target directory to the kernel");
    let token = contain_profile_dir(&slashed, &w.tmp).unwrap();
    assert_eq!(token.as_str(), w.s.text("tmp/iris-session-evil"));
    assert_eq!(remove_profile_dir(&token), Removal::Kept);
    assert!(fs::symlink_metadata(&link).unwrap().file_type().is_symlink(), "the link itself is untouched");
    w.canary_intact();
}

#[test]
fn a_dotdot_hop_through_a_symlink_deletes_nothing_the_text_did_not_name() {
    let w = World::new("hop");
    // text: tmp/hop/../iris-session-victim = tmp/iris-session-victim. Kernel: hop -> ext, so `..` is the scratch root.
    symlink(w.s.path("ext"), w.s.path("tmp/hop")).unwrap();
    let victim = w.s.path("iris-session-victim");
    fs::create_dir_all(&victim).unwrap();
    fs::write(victim.join("precious.txt"), CANARY).unwrap();
    let raw = w.s.text("tmp/hop/../iris-session-victim");
    assert!(fs::metadata(&raw).unwrap().is_dir(), "the hazard is real: the kernel resolves the raw string to the victim");
    let token = contain_profile_dir(&raw, &w.tmp).unwrap();
    assert_eq!(token.as_str(), w.s.text("tmp/iris-session-victim"), "the token holds the NORMALISED string");
    assert_eq!(remove_profile_dir(&token), Removal::Kept, "nothing is at the validated string, and Removed is never claimed");
    assert_eq!(fs::read_to_string(victim.join("precious.txt")).unwrap(), CANARY, "the victim survives");
    w.canary_intact();
}

#[test]
fn every_path_that_is_not_a_direct_prefixed_child_of_the_temp_root_gets_no_token() {
    let w = World::new("refuse");
    fs::create_dir_all(w.s.path("tmp/iris-session-a")).unwrap();
    fs::create_dir_all(w.s.path("ext/iris-session-a")).unwrap();
    let t = |p: &str| contain_profile_dir(p, &w.tmp);
    for (raw, why) in [
        (w.s.text("ext/iris-session-a"), Refusal::WrongParent),
        (w.s.text("tmp/sub/iris-session-a"), Refusal::WrongParent),
        (w.s.text("tmp/iris-session-a/sub"), Refusal::WrongParent),
        (w.s.text("tmp/iris-session-a/.."), Refusal::WrongParent),
        (w.s.text("tmp"), Refusal::WrongParent),
        ("/".to_string(), Refusal::WrongParent),
        ("/home".to_string(), Refusal::WrongParent),
        ("iris-session-a".to_string(), Refusal::WrongParent),
        (w.s.text("tmp/Iris-Session-a"), Refusal::WrongName),
        (w.s.text("tmp/IRIS-SESSION-a"), Refusal::WrongName),
        (w.s.text("tmp/evil-iris-session-a"), Refusal::WrongName),
        (w.s.text("tmp/other"), Refusal::WrongName),
        (w.s.text("tmp").to_uppercase() + "/iris-session-a", Refusal::WrongParent),
        (String::new(), Refusal::NotAPath),
    ] {
        assert_eq!(t(&raw), Err(why), "{raw:?}");
    }
    // a NUL is judged as text (agreeing with the Python about which records confirm) and stops at the delete
    let nul = t(&format!("{}\0", w.s.text("tmp/iris-session-a"))).unwrap();
    assert_eq!(remove_profile_dir(&nul), Removal::Kept);
    // a different-CASE spelling of an existing directory is refused whatever the file system would say, and nothing is touched
    assert!(w.s.path("tmp/iris-session-a").exists() && w.s.path("ext/iris-session-a").exists());
    w.canary_intact();
}

#[test]
fn a_profile_path_that_is_a_file_is_kept_and_not_called_removed() {
    let w = World::new("file");
    fs::write(w.s.path("tmp/iris-session-file"), "not a directory").unwrap();
    let token = contain_profile_dir(&w.s.text("tmp/iris-session-file"), &w.tmp).unwrap();
    assert_eq!(remove_profile_dir(&token), Removal::Kept);
    assert!(w.s.path("tmp/iris-session-file").exists());
    let gone = contain_profile_dir(&w.s.text("tmp/iris-session-never-made"), &w.tmp).unwrap();
    assert_eq!(remove_profile_dir(&gone), Removal::Kept, "nothing there is not 'removed' by this call");
}

#[test]
fn an_artifact_dir_goes_only_when_it_is_empty_named_by_its_session_and_directly_in_the_root() {
    let w = World::new("artifact");
    let root = ArtifactsRoot::beside(&w.s.text("sessions.json"));
    assert_eq!(root.as_str(), w.s.text("artifacts"));
    fs::create_dir_all(w.s.path("artifacts/s4242")).unwrap();
    fs::create_dir_all(w.s.path("artifacts/s5/downloads")).unwrap();
    fs::write(w.s.path("artifacts/s5/shot.png"), "evidence").unwrap();
    let empty = contain_artifact_dir("s4242", &w.s.text("artifacts/s4242"), &root).unwrap();
    assert!(remove_empty_artifact_dir(&empty));
    assert!(!w.s.path("artifacts/s4242").exists());
    let full = contain_artifact_dir("s5", &w.s.text("artifacts/s5"), &root).unwrap();
    assert!(!remove_empty_artifact_dir(&full), "the kernel refuses a directory that holds evidence");
    assert!(w.s.path("artifacts/s5/shot.png").exists());
    // a symlink at the artifact path: rmdir refuses it (ENOTDIR) and the target survives
    symlink(w.s.path("ext/canary"), w.s.path("artifacts/s6")).unwrap();
    let link = contain_artifact_dir("s6", &w.s.text("artifacts/s6"), &root).unwrap();
    assert!(!remove_empty_artifact_dir(&link));
    // refusals: the sibling that only shares a prefix, another session's id, a non-minted id, outside the root
    fs::create_dir_all(w.s.path("artifacts-evil/s7")).unwrap();
    assert_eq!(contain_artifact_dir("s7", &w.s.text("artifacts-evil/s7"), &root), Err(Refusal::WrongParent));
    assert_eq!(contain_artifact_dir("s7", &w.s.text("artifacts/s8"), &root), Err(Refusal::WrongName));
    assert_eq!(contain_artifact_dir("../s7", &w.s.text("artifacts/../s7"), &root), Err(Refusal::BadSessionId));
    assert_eq!(contain_artifact_dir("s7\n", &w.s.text("artifacts/s7\n"), &root), Err(Refusal::BadSessionId));
    assert_eq!(contain_artifact_dir("s7", &w.s.text("ext/s7"), &root), Err(Refusal::WrongParent));
    // a hop through a symlinked directory: the text says artifacts/s9, the kernel would say ext/../s9
    symlink(w.s.path("ext"), w.s.path("artifacts/hop")).unwrap();
    fs::create_dir_all(w.s.path("s9")).unwrap();
    let hop = contain_artifact_dir("s9", &w.s.text("artifacts/hop/../s9"), &root).unwrap();
    assert_eq!(hop.as_str(), w.s.text("artifacts/s9"));
    assert!(!remove_empty_artifact_dir(&hop), "nothing at the validated string");
    assert!(w.s.path("s9").exists(), "the empty directory the raw string reached survives");
    w.canary_intact();
}
