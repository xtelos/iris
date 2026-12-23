//! The temp root is decided as CPython's `tempfile` decides it (security audit MED-2, review LOW), because every profile-directory
//! judgement is made against it: a Rust that picked another root than the Python would confirm none of the Python's records and
//! its next write would erase them.
//!
//! `tempfile._get_default_tempdir` proves a candidate usable by creating a file with a RANDOM name (`O_CREAT|O_EXCL`, mode 0600),
//! writing it and unlinking it, retrying on `FileExistsError` up to 100 times, and moves to the next candidate only on any other
//! error or after the 100th collision. The earlier probe was `.iris-state-probe-<own pid>`: predictable, so a planted file moved the
//! root to `/tmp`.
//!
//! The result is printed with `{:?}` so these tests read the same on either return type (`Option` before, `Result` now).

mod common;

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;

use common::Scratch;
use iris_state::dirs;

fn env_of(pairs: &[(&str, String)]) -> HashMap<String, String> {
    pairs.iter().map(|(k, v)| ((*k).to_string(), v.clone())).collect()
}

#[test]
fn a_planted_file_at_the_old_probe_name_does_not_move_the_temp_root() {
    let s = Scratch::new("planted");
    let tmp = s.text("tmp");
    fs::create_dir_all(&tmp).unwrap();
    // every name the old probe could have used for this process
    fs::write(format!("{tmp}/.iris-state-probe-{}", std::process::id()), "planted").unwrap();
    let got = format!("{:?}", dirs::temp_dir(&env_of(&[("TMPDIR", tmp.clone())])));
    assert!(got.contains(&tmp), "TMPDIR is usable and is the first candidate, so it is the root: {got}");
}

#[test]
fn the_probe_leaves_nothing_behind_and_is_not_named_after_the_process() {
    let s = Scratch::new("clean");
    let tmp = s.text("tmp");
    fs::create_dir_all(&tmp).unwrap();
    let got = format!("{:?}", dirs::temp_dir(&env_of(&[("TMPDIR", tmp.clone())])));
    assert!(got.contains(&tmp), "{got}");
    assert_eq!(fs::read_dir(&tmp).unwrap().count(), 0, "the probe file is unlinked");
}

#[test]
fn an_unwritable_first_candidate_falls_to_the_next_as_the_python_does() {
    let s = Scratch::new("unwritable");
    let (a, b) = (s.text("a"), s.text("b"));
    fs::create_dir_all(&a).unwrap();
    fs::create_dir_all(&b).unwrap();
    fs::set_permissions(&a, fs::Permissions::from_mode(0o500)).unwrap();
    let got = format!("{:?}", dirs::temp_dir(&env_of(&[("TMPDIR", a.clone()), ("TEMP", b.clone())])));
    fs::set_permissions(&a, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(got.contains(&b) && !got.contains(&a), "{got}");
}

#[test]
fn a_candidate_whose_every_random_name_collides_is_given_up_after_a_hundred_tries_as_the_python_does() {
    let s = Scratch::new("collide");
    let (a, b) = (s.text("a"), s.text("b"));
    fs::create_dir_all(&a).unwrap();
    fs::create_dir_all(&b).unwrap();
    fs::write(format!("{a}/taken"), "planted").unwrap();
    let mut tries = 0;
    let got = dirs::pick_temp_dir(&[a.clone(), b.clone()], &mut || {
        tries += 1;
        Ok(if tries <= 100 { "taken".to_string() } else { format!("fresh{tries}") })
    });
    assert_eq!(got, Ok(b), "100 collisions in `a` move on to `b`, exactly `range(100)` of tempfile");
    assert_eq!(tries, 101);
    assert_eq!(fs::read_to_string(format!("{a}/taken")).unwrap(), "planted", "a planted file is never written through or removed");
}

#[test]
fn when_no_candidate_takes_a_probe_the_root_is_undecided_and_named_never_guessed() {
    let s = Scratch::new("none");
    let a = s.text("a");
    fs::create_dir_all(&a).unwrap();
    fs::write(format!("{a}/taken"), "x").unwrap();
    let got = dirs::pick_temp_dir(&[a, s.text("never-made")], &mut || Ok("taken".to_string()));
    assert_eq!(got, Err(dirs::TempDirError::NoUsableCandidate));
}

#[test]
fn the_random_names_come_from_the_os_and_have_the_pythons_alphabet() {
    let mut names = dirs::RandomNames::new().unwrap();
    let seen: std::collections::HashSet<String> = (0..200).map(|_| names.next_name().unwrap()).collect();
    assert!(seen.len() > 190, "200 draws from 37^8 do not repeat: {}", seen.len());
    assert!(seen.iter().all(|n| n.len() == 8 && n.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')));
}

#[test]
fn an_empty_variable_is_skipped_and_a_missing_directory_falls_through() {
    let s = Scratch::new("skip");
    let b = s.text("b");
    fs::create_dir_all(&b).unwrap();
    let got = format!("{:?}", dirs::temp_dir(&env_of(&[("TMPDIR", String::new()), ("TEMP", s.text("never-made")), ("TMP", b.clone())])));
    assert!(got.contains(&b), "{got}");
}
