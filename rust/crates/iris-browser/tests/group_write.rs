//! A group-writable path is trusted only when the group is this user's own private group (the account lookup is injected here).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use iris_browser::trust::{ancestors_problem_facts, ancestors_problem_judging, tree_problem_facts, tree_problem_judging};

struct Dir(PathBuf);

impl Dir {
    /// `<root>/mid/leaf/file`, every directory 0755 and the file 0644.
    fn new(tag: &str) -> Dir {
        let root = std::env::temp_dir().join(format!("iris-gw-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("mid/leaf")).unwrap();
        fs::write(root.join("mid/leaf/file"), "x").unwrap();
        let d = Dir(root);
        for (p, mode) in [("", 0o755), ("mid", 0o755), ("mid/leaf", 0o755), ("mid/leaf/file", 0o644)] {
            chmod(&d.0.join(p), mode);
        }
        d
    }

    fn leaf(&self) -> PathBuf {
        self.0.join("mid/leaf")
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// A group with a second member.
fn shared(_: u32) -> bool {
    false
}

/// The user's own private group.
fn private(_: u32) -> bool {
    true
}

#[test]
fn a_directory_or_file_a_shared_group_can_write_is_refused_wherever_it_is() {
    for (tag, which, mode) in [("above", "mid", 0o775), ("leaf", "mid/leaf", 0o775), ("file", "mid/leaf/file", 0o664)] {
        let d = Dir::new(tag);
        chmod(&d.0.join(which), mode);
        let why = tree_problem_judging(&d.leaf(), false, &shared).unwrap_or_else(|| panic!("{tag}: accepted"));
        assert!(why.contains("writable by its group") && why.contains(&d.0.join(which).display().to_string()), "{tag}: {why}");
        assert_eq!(tree_problem_judging(&d.leaf(), false, &private), None, "{tag}: a private group");
    }
}

#[test]
fn the_directories_above_a_path_are_judged_by_the_same_rule() {
    let d = Dir::new("ancestors");
    chmod(&d.0.join("mid"), 0o775);
    let path = d.leaf().join("not-made-yet");
    let why = ancestors_problem_judging(&path, false, &shared).expect("accepted");
    assert!(why.contains("writable by its group"), "{why}");
    assert_eq!(ancestors_problem_judging(&path, false, &private), None);
}

#[test]
fn a_sticky_directory_and_a_tree_nobody_else_can_reach_stay_trusted() {
    let d = Dir::new("sticky");
    chmod(&d.0.join("mid"), 0o1775);
    assert_eq!(tree_problem_judging(&d.leaf(), false, &shared), None, "sticky");
    // a directory only its owner can pass shields what is under it, whatever the group bits there say
    chmod(&d.0.join("mid"), 0o700);
    chmod(&d.leaf(), 0o775);
    chmod(&d.leaf().join("file"), 0o666);
    assert_eq!(tree_problem_judging(&d.leaf(), true, &shared), None, "shielded");
}

#[test]
fn a_directory_a_shared_group_can_pass_does_not_shield_what_is_under_it() {
    // nobody outside the group can reach below a 0750 directory, but the group can, so its write bits below still count
    let d = Dir::new("group-pass");
    chmod(&d.0.join("mid"), 0o750);
    chmod(&d.leaf(), 0o775);
    assert!(tree_problem_judging(&d.leaf(), true, &shared).is_some(), "a shared group can pass `mid`");
    assert_eq!(tree_problem_judging(&d.leaf(), true, &private), None, "a private group can pass it, which is nobody else");
    chmod(&d.leaf(), 0o755);
    chmod(&d.leaf().join("file"), 0o646);
    assert!(tree_problem_judging(&d.leaf(), true, &shared).is_some(), "a group member could write a world-writable file it can reach");
}

/// With an access list, the group bits are the list's mask and say nothing about who the group is. The fact is injected here
/// (`iris-os` tests the real one); the second test below uses a real list where `setfacl` is installed.
#[test]
fn group_write_on_a_path_with_an_access_list_is_shared_even_for_a_private_group_and_it_does_not_shield() {
    let d = Dir::new("acl");
    let listed = |path: &'static str, root: &Path| {
        let at = root.join(path);
        move |p: &Path| p == at
    };
    chmod(&d.0.join("mid/leaf/file"), 0o664);
    let why = tree_problem_facts(&d.leaf(), false, &private, &listed("mid/leaf/file", &d.0)).expect("accepted");
    assert!(why.contains("access list") && why.contains(&d.0.join("mid/leaf/file").display().to_string()), "{why}");
    assert_eq!(tree_problem_facts(&d.leaf(), false, &private, &|_| false), None, "control: no list");
    chmod(&d.0.join("mid/leaf/file"), 0o644);
    assert_eq!(tree_problem_facts(&d.leaf(), false, &private, &|_| true), None, "a list that grants no write through the mask");
    chmod(&d.0.join("mid"), 0o775);
    assert!(ancestors_problem_facts(&d.leaf(), false, &private, &listed("mid", &d.0)).is_some());
    // a directory with a list that somebody can pass does not shield what is below it
    chmod(&d.0.join("mid"), 0o710);
    chmod(&d.leaf().join("file"), 0o666);
    assert_eq!(tree_problem_facts(&d.leaf(), true, &private, &|_| false), None, "control: only the private group passes");
    assert!(tree_problem_facts(&d.leaf(), true, &private, &listed("mid", &d.0)).is_some(), "shielded by a listed directory");
}

#[test]
fn a_real_access_list_is_seen_where_setfacl_is_installed() {
    let d = Dir::new("setfacl");
    let file = d.leaf().join("file");
    match std::process::Command::new("setfacl").args(["-m", "u:65534:rw"]).arg(&file).status() {
        Ok(status) if status.success() => {
            let why = tree_problem_judging(&d.leaf(), false, &private).expect("accepted");
            assert!(why.contains("access list"), "{why}");
        }
        _ => println!("setfacl is not available here: the injected fact above and iris-os's own test are what ran"),
    }
}
