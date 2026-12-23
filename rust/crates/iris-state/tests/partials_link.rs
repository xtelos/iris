//! The reaper's discards (`iris_state::partials`) act on an artifact directory the RECORD names. A record is a user-writable file, so what stands at that path can be a link planted
//! by anything with the user's write access: the discard must leave a linked artifact directory alone, and so must everything it leads to (security audit of 2026-12-07, finding 3).
//! Each test plants a victim directory with the shape the discard looks for, links the artifact directory to it, and asserts the victim is untouched.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use iris_state::partials::{discard_staging, discard_unadopted, remove_empty_downloads_dir};

const GUID: &str = "0b1f2c3d-4e5f-6789-abcd-ef0123456789";

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let p = fs::canonicalize(std::env::temp_dir()).unwrap().join(format!("iris-partials-link-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Scratch(p)
    }
    fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn text(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

#[test]
fn an_artifact_directory_that_is_a_link_keeps_its_targets_staged_uploads() {
    let s = Scratch::new("uploads");
    let victim = s.path("victim");
    fs::create_dir_all(victim.join("uploads/n1-abcdefgh/1")).unwrap();
    fs::write(victim.join("uploads/n1-abcdefgh/1/mine.txt"), b"not iris's").unwrap();
    let link = s.path("s1");
    symlink(&victim, &link).unwrap();
    assert!(!discard_staging(&text(&link)), "a linked artifact directory is not iris's to clean");
    assert!(victim.join("uploads/n1-abcdefgh/1/mine.txt").exists(), "the target's uploads/ was deleted through the link");
    // a trailing slash makes the kernel follow the link, so it is not allowed to reach the door as a way round
    assert!(!discard_staging(&format!("{}/", text(&link))));
    assert!(victim.join("uploads/n1-abcdefgh/1/mine.txt").exists(), "the target's uploads/ was deleted through the link and a slash");
    // the same directory, reached by its own name, is cleaned
    assert!(discard_staging(&text(&victim)));
    assert!(!victim.join("uploads").exists());
}

#[test]
fn an_artifact_directory_that_is_a_link_keeps_its_targets_download_partials_and_empty_downloads_directory() {
    let s = Scratch::new("downloads");
    let victim = s.path("victim");
    fs::create_dir_all(victim.join("downloads")).unwrap();
    fs::write(victim.join("downloads").join(GUID), b"x").unwrap();
    fs::write(victim.join("downloads").join(format!("{GUID}.crdownload")), b"y").unwrap();
    let link = s.path("s1");
    symlink(&victim, &link).unwrap();
    let l = text(&link);
    assert_eq!(discard_unadopted(&l, None), 0, "the sweep followed the link");
    assert_eq!(discard_unadopted(&l, Some(&[GUID.to_string()])), 0, "the exact discard followed the link");
    assert_eq!(discard_unadopted(&format!("{l}/"), None), 0, "a trailing slash is a way round");
    assert!(victim.join("downloads").join(GUID).exists() && victim.join("downloads").join(format!("{GUID}.crdownload")).exists());
    // an EMPTY downloads directory behind a link is not removed either
    let empty = s.path("victim2");
    fs::create_dir_all(empty.join("downloads")).unwrap();
    let link2 = s.path("s2");
    symlink(&empty, &link2).unwrap();
    assert!(!remove_empty_downloads_dir(&text(&link2)), "the empty downloads/ behind a link was removed");
    assert!(empty.join("downloads").is_dir());
    // by its own name each one still works: the discard takes both partials, then the directory goes once it is empty
    assert_eq!(discard_unadopted(&text(&victim), None), 2);
    assert!(remove_empty_downloads_dir(&text(&victim)));
    assert!(remove_empty_downloads_dir(&text(&empty)));
}

#[test]
fn a_downloads_or_uploads_directory_that_is_itself_a_link_is_still_left_alone() {
    let s = Scratch::new("leaf");
    let dir = s.path("s1");
    let elsewhere = s.path("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    fs::write(elsewhere.join(GUID), b"x").unwrap();
    fs::create_dir_all(&dir).unwrap();
    symlink(&elsewhere, dir.join("downloads")).unwrap();
    symlink(&elsewhere, dir.join("uploads")).unwrap();
    assert_eq!(discard_unadopted(&text(&dir), None), 0);
    assert!(!discard_staging(&text(&dir)));
    assert!(!remove_empty_downloads_dir(&text(&dir)));
    assert!(elsewhere.join(GUID).exists());
}
