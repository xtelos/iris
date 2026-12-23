//! P8-37: the filesystem door of downloads (`iris/paths.py`, the DOWNLOADS section) with no browser: every refusal the door makes, against files this test plants where Chrome's file
//! would be. The names it judges and the directory it opens are the ones a real download goes through (`tests/downloads_real.rs` runs the same door under a real Chrome).

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use iris_ritual::downloads_fs::{adopt_download, discard_download, discard_unadopted, download_name_refusal, ensure_downloads_dir, is_chrome_temp_name, owned_session_dir, rel_to_root, remove_empty_downloads_dir};
use iris_state::outpath::Door;

const GUID: &str = "11111111-2222-4333-8444-555555555555";
/// sha256("hello")
const HELLO: &str = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";

struct World {
    root: PathBuf,
    env: HashMap<String, String>,
}

impl World {
    fn new(name: &str) -> World {
        let root = std::env::temp_dir().join(format!("iris-dl-door-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("artifacts")).unwrap();
        let mut env = HashMap::new();
        env.insert("HOME".to_string(), root.join("home").to_string_lossy().into_owned());
        env.insert("IRIS_SESSIONS".to_string(), root.join("sessions.json").to_string_lossy().into_owned());
        World { root, env }
    }
    fn door(&self) -> Door<'_> {
        Door::new(&self.env)
    }
    /// A session artifact directory inside the root.
    fn session(&self, name: &str) -> String {
        let p = self.root.join("artifacts").join(name);
        fs::create_dir_all(&p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        p.to_string_lossy().into_owned()
    }
    /// The downloads directory of a session, made by the door.
    fn downloads(&self, session: &str) -> String {
        ensure_downloads_dir(&self.door(), session).unwrap_or_else(|e| panic!("the door refused a plain session: {e}"))
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn put(dir: &str, name: &str, body: &[u8]) -> PathBuf {
    let p = Path::new(dir).join(name);
    fs::write(&p, body).unwrap();
    p
}

fn names(v: &[&str]) -> std::vec::IntoIter<String> {
    v.iter().map(|s| (*s).to_string()).collect::<Vec<_>>().into_iter()
}

fn adopt(w: &World, session: &str, guid: &str, wanted: &[&str], cap: i64) -> Result<iris_ritual::downloads_fs::Adopted, String> {
    adopt_download(&w.door(), session, guid, &mut names(wanted), cap)
}

#[test]
fn the_downloads_directory_is_made_private_and_a_loose_mode_is_repaired() {
    let w = World::new("mode");
    let s = w.session("s1");
    let d = w.downloads(&s);
    assert_eq!(d, format!("{s}/downloads"));
    assert_eq!(fs::metadata(&d).unwrap().mode() & 0o777, 0o700);
    fs::set_permissions(&d, fs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(ensure_downloads_dir(&w.door(), &s).unwrap(), d);
    assert_eq!(fs::metadata(&d).unwrap().mode() & 0o777, 0o700, "a directory left loose is repaired, never trusted");
}

#[test]
fn a_symlinked_downloads_directory_is_refused_and_never_followed() {
    let w = World::new("lnk-dl");
    let s = w.session("s1");
    let elsewhere = w.root.join("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    symlink(&elsewhere, format!("{s}/downloads")).unwrap();
    let err = ensure_downloads_dir(&w.door(), &s).expect_err("a link where the directory goes");
    assert!(!err.is_empty(), "{err}");
    assert!(fs::read_dir(&elsewhere).unwrap().next().is_none(), "nothing was made in the link's target");
}

#[test]
fn a_symlinked_session_directory_is_refused() {
    let w = World::new("lnk-sess");
    let real = w.root.join("real-session");
    fs::create_dir_all(&real).unwrap();
    let link = w.root.join("artifacts/s1");
    symlink(&real, &link).unwrap();
    let err = ensure_downloads_dir(&w.door(), link.to_str().unwrap()).expect_err("a link is the session dir");
    assert!(err.contains("not a plain directory"), "{err}");
    assert!(!real.join("downloads").exists(), "nothing was made behind the link");
}

#[test]
fn a_symlinked_parent_of_the_session_directory_is_refused() {
    let w = World::new("lnk-parent");
    let outside = w.root.join("outside");
    fs::create_dir_all(outside.join("s1")).unwrap();
    symlink(&outside, w.root.join("artifacts/via")).unwrap();
    let path = w.root.join("artifacts/via/s1");
    // `lstat` of the last component alone says plain directory: the real path is what names the escape
    let err = ensure_downloads_dir(&w.door(), path.to_str().unwrap()).expect_err("the parent is a link out of the root");
    assert!(err.contains("outside iris's artifact root") || err.contains("outside"), "{err}");
    assert!(!outside.join("s1/downloads").exists(), "nothing was made outside the root");
}

#[test]
fn a_session_directory_outside_the_artifact_root_is_refused() {
    let w = World::new("outside");
    let other = w.root.join("not-the-root/s1");
    fs::create_dir_all(&other).unwrap();
    assert!(owned_session_dir(&w.door(), other.to_str().unwrap()).is_some());
    assert!(ensure_downloads_dir(&w.door(), other.to_str().unwrap()).is_err());
    assert!(!other.join("downloads").exists());
}

#[test]
fn a_relative_or_nul_session_directory_is_refused_before_anything_is_touched() {
    let w = World::new("rel");
    for bad in ["artifacts/s1", "", "/tmp/a\0b"] {
        assert!(ensure_downloads_dir(&w.door(), bad).is_err(), "{bad:?}");
    }
}

#[test]
fn a_finished_download_is_named_hashed_and_made_owner_only_and_the_guid_name_goes() {
    let w = World::new("adopt");
    let s = w.session("s1");
    let d = w.downloads(&s);
    put(&d, GUID, b"hello");
    fs::set_permissions(format!("{d}/{GUID}"), fs::Permissions::from_mode(0o755)).unwrap();
    let got = adopt(&w, &s, GUID, &["report.txt"], 1 << 20).expect("adopted");
    assert_eq!((got.name.as_str(), got.bytes, got.sha256.as_str()), ("report.txt", 5, HELLO));
    assert_eq!(got.path, format!("{d}/report.txt"));
    let meta = fs::symlink_metadata(&got.path).unwrap();
    assert_eq!(meta.mode() & 0o7777, 0o600, "no execute bit, nobody else reads it");
    assert_eq!(meta.nlink(), 1);
    assert!(!Path::new(&format!("{d}/{GUID}")).exists(), "the GUID name is gone");
    assert_eq!(rel_to_root(&w.door(), &got.path).as_deref(), Some("s1/downloads/report.txt"));
}

#[test]
fn a_name_already_taken_makes_the_next_candidate_the_choice_and_the_taken_file_is_untouched() {
    let w = World::new("taken");
    let s = w.session("s1");
    let d = w.downloads(&s);
    put(&d, "a.txt", b"mine");
    put(&d, GUID, b"hello");
    let got = adopt(&w, &s, GUID, &["a.txt", "a-2.txt"], 1 << 20).unwrap();
    assert_eq!(got.name, "a-2.txt");
    assert_eq!(fs::read(format!("{d}/a.txt")).unwrap(), b"mine", "an existing file is never replaced");
}

#[test]
fn a_dangling_link_in_the_way_is_skipped_and_never_written_through() {
    let w = World::new("dangling");
    let s = w.session("s1");
    let d = w.downloads(&s);
    let target = w.root.join("victim.txt");
    symlink(&target, format!("{d}/a.txt")).unwrap();
    put(&d, GUID, b"hello");
    let got = adopt(&w, &s, GUID, &["a.txt", "a-2.txt"], 1 << 20).unwrap();
    assert_eq!(got.name, "a-2.txt");
    assert!(!target.exists(), "the link's target was never created");
}

#[test]
fn every_candidate_taken_keeps_the_download_under_its_guid_name_and_says_so() {
    let w = World::new("alltaken");
    let s = w.session("s1");
    let d = w.downloads(&s);
    put(&d, "a.txt", b"1");
    put(&d, "a-2.txt", b"2");
    put(&d, GUID, b"hello");
    let err = adopt(&w, &s, GUID, &["a.txt", "a-2.txt"], 1 << 20).expect_err("nothing free");
    assert!(err.contains("every candidate name"), "{err}");
    assert!(Path::new(&format!("{d}/{GUID}")).exists());
}

#[test]
fn a_file_over_the_cap_is_refused_and_nothing_is_named() {
    let w = World::new("cap");
    let s = w.session("s1");
    let d = w.downloads(&s);
    put(&d, GUID, &vec![7_u8; 2048]);
    let err = adopt(&w, &s, GUID, &["big.bin"], 1024).expect_err("2048 > 1024");
    assert!(err.contains("larger than the cap of 1024 bytes"), "{err}");
    assert!(!Path::new(&format!("{d}/big.bin")).exists());
    assert_eq!(discard_download(&s, GUID), 1, "the refused file is removed by the discard");
    assert!(fs::read_dir(&d).unwrap().next().is_none());
}

#[test]
fn a_link_planted_where_chromes_file_goes_is_never_followed() {
    let w = World::new("plant");
    let s = w.session("s1");
    let d = w.downloads(&s);
    let secret = w.root.join("secret.txt");
    fs::write(&secret, b"top secret").unwrap();
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o644)).unwrap();
    symlink(&secret, format!("{d}/{GUID}")).unwrap();
    let err = adopt(&w, &s, GUID, &["stolen.txt"], 1 << 20).expect_err("a link at the GUID name");
    assert!(err.contains("could not open the downloaded file"), "{err}");
    assert!(!Path::new(&format!("{d}/stolen.txt")).exists(), "the secret was not linked into the directory");
    assert_eq!(fs::metadata(&secret).unwrap().mode() & 0o777, 0o644, "its mode was not touched");
    assert_eq!(discard_download(&s, GUID), 1, "the discard unlinks the link and never follows it");
    assert!(secret.exists(), "the link's target survived the discard");
}

#[test]
fn a_hard_linked_file_is_refused() {
    let w = World::new("hard");
    let s = w.session("s1");
    let d = w.downloads(&s);
    let other = put(&d, "other.txt", b"hello");
    fs::hard_link(&other, format!("{d}/{GUID}")).unwrap();
    let err = adopt(&w, &s, GUID, &["x.txt"], 1 << 20).expect_err("two links");
    assert!(err.contains("link"), "{err}");
    assert!(!Path::new(&format!("{d}/x.txt")).exists());
}

#[test]
fn a_fifo_where_the_file_goes_is_not_a_regular_file_and_does_not_block() {
    let w = World::new("fifo");
    let s = w.session("s1");
    let d = w.downloads(&s);
    let c = std::ffi::CString::new(format!("{d}/{GUID}")).unwrap();
    // SAFETY: a valid NUL-terminated path in a directory this test owns.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    let err = adopt(&w, &s, GUID, &["x.txt"], 1 << 20).expect_err("a FIFO");
    assert!(err.contains("not a regular file"), "{err}");
}

#[test]
fn a_name_that_is_not_a_leaf_and_a_guid_that_is_not_chromes_are_refused_at_the_door() {
    let w = World::new("names");
    let s = w.session("s1");
    let d = w.downloads(&s);
    put(&d, GUID, b"hello");
    for bad in ["../x", "a/b", "a\\b", "..", ".", "", "a\0b", &"n".repeat(256)] {
        let err = adopt(&w, &s, GUID, &[bad], 1 << 20).expect_err(bad);
        assert!(!err.is_empty());
        assert_eq!(download_name_refusal(bad).is_some(), true, "{bad:?}");
    }
    assert!(Path::new(&format!("{d}/{GUID}")).exists(), "a refused name leaves the file where it was");
    for bad_guid in ["../../etc/passwd", "abc", "", "zzzzzzzz-zzzz"] {
        assert!(adopt(&w, &s, bad_guid, &["x"], 1 << 20).is_err(), "{bad_guid:?}");
    }
    assert_eq!(discard_download(&s, "../../etc/passwd"), 0);
}

#[test]
fn the_move_re_judges_the_directory_so_a_swap_for_a_link_after_the_open_is_refused() {
    let w = World::new("swap");
    let s = w.session("s1");
    let d = w.downloads(&s);
    let evil = w.root.join("evil");
    fs::create_dir_all(&evil).unwrap();
    fs::write(evil.join(GUID), b"hello").unwrap();
    fs::remove_dir_all(&d).unwrap();
    symlink(&evil, &d).unwrap();
    let err = adopt(&w, &s, GUID, &["x.txt"], 1 << 20).expect_err("the directory is a link now");
    assert!(!err.is_empty());
    assert!(!evil.join("x.txt").exists(), "nothing was named inside the link's target");
}

#[test]
fn the_sweep_of_a_dead_session_takes_only_names_shaped_like_chromes_temp_file() {
    let w = World::new("sweep");
    let s = w.session("s1");
    let d = w.downloads(&s);
    put(&d, GUID, b"a");
    put(&d, &format!("{GUID}.crdownload"), b"b");
    put(&d, "report.txt", b"keep");
    put(&d, "11111111-2222-4333-8444", b"keep too");
    assert_eq!(discard_unadopted(&s, None), 2);
    let mut left: Vec<String> = fs::read_dir(&d).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    left.sort();
    assert_eq!(left, vec!["11111111-2222-4333-8444".to_string(), "report.txt".to_string()]);
    assert!(!remove_empty_downloads_dir(&s), "a directory that holds a file is never removed");
    for f in &left {
        fs::remove_file(format!("{d}/{f}")).unwrap();
    }
    assert!(remove_empty_downloads_dir(&s));
}

#[test]
fn the_sweep_with_the_trackers_guids_takes_exactly_those_and_never_a_look_alike() {
    let w = World::new("sweep-guids");
    let s = w.session("s1");
    let d = w.downloads(&s);
    let other = "99999999-2222-4333-8444-555555555555";
    put(&d, GUID, b"a");
    put(&d, other, b"b");
    assert_eq!(discard_unadopted(&s, Some(&[GUID.to_string()])), 1);
    assert!(Path::new(&format!("{d}/{other}")).exists(), "a name the tracker never saw is not its partial");
}

#[test]
fn chromes_temp_name_shape_is_exactly_a_canonical_uuid() {
    for ok in [GUID, &format!("{GUID}.crdownload"), "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"] {
        assert!(is_chrome_temp_name(ok), "{ok}");
    }
    for no in ["", "report.txt", "11111111-2222-4333-8444", "1111111g-2222-4333-8444-555555555555", &format!("{GUID}x"), &format!("x{GUID}")] {
        assert!(!is_chrome_temp_name(no), "{no}");
    }
}

#[test]
fn a_session_directory_that_is_a_link_keeps_its_targets_downloads_through_every_discard() {
    // The reaper's sibling in `iris_state::partials` has the same test (security audit of 2026-12-07, finding 3): a record names the directory, a record is user-writable, and a link
    // planted at that path must lead nowhere. Only the LEAF used to be refused.
    let w = World::new("linked-session");
    let real = w.session("real");
    let d = w.downloads(&real);
    put(&d, GUID, b"a");
    put(&d, &format!("{GUID}.crdownload"), b"b");
    let empty = w.session("real2");
    w.downloads(&empty);
    let (link, link2) = (w.root.join("artifacts/s1"), w.root.join("artifacts/s2"));
    symlink(&real, &link).unwrap();
    symlink(&empty, &link2).unwrap();
    let l = link.to_string_lossy().into_owned();
    assert_eq!(discard_unadopted(&l, None), 0, "the sweep followed the link");
    assert_eq!(discard_unadopted(&l, Some(&[GUID.to_string()])), 0, "the exact discard followed the link");
    assert_eq!(discard_download(&l, GUID), 0, "the single discard followed the link");
    assert_eq!(discard_unadopted(&format!("{l}/"), None), 0, "a trailing slash is a way round");
    assert!(Path::new(&format!("{d}/{GUID}")).exists() && Path::new(&format!("{d}/{GUID}.crdownload")).exists());
    assert!(!remove_empty_downloads_dir(&link2.to_string_lossy()), "the empty downloads/ behind a link was removed");
    assert!(Path::new(&format!("{empty}/downloads")).is_dir());
    // by its own name the same directory is cleaned
    assert_eq!(discard_unadopted(&real, None), 2);
    assert!(remove_empty_downloads_dir(&empty));
}
