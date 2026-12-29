//! The installer, end to end, with no network: a good archive installs and a hostile or tampered one installs NOTHING.
//!
//! Each hostile archive is a good archive plus one bad entry, hashed so the pin check passes (the extraction is what is under
//! test; the hash check has its own cases), and each case asserts three things: the state and cause by name, that the install root
//! holds nothing afterwards (no staging directory, no partial tree, no version directory), and that no file the entry tried to reach
//! outside the extraction directory exists.

mod common;

use common::{good_items, hex_sha256, pin_for, tree, zip, Item, MemFetch, Scratch};
use iris_browser::extract::Limits;
use iris_browser::install::{self, install, ALREADY_INSTALLED, BAD_ARCHIVE, DOWNLOAD_FAILED, HASH_MISMATCH, INSTALLED, INSTALL_FAILED};
use iris_browser::pin::{Build, Status};

const V: &str = "1.2.3.4";

fn run(scratch: &Scratch, archive: Vec<u8>) -> (install::Outcome, MemFetch) {
    let pin = pin_for(&archive);
    let fetch = MemFetch::new(archive);
    let out = install(&scratch.root(), V, &pin, &fetch, &Limits::default());
    (out, fetch)
}

fn assert_refused_and_nothing_left(scratch: &Scratch, out: &install::Outcome, state: &str, cause: &str) {
    assert_eq!(out.state, state, "{}", out.reason);
    assert_eq!(out.cause.as_deref(), Some(cause), "{}", out.reason);
    assert!(out.binary.is_none());
    assert_eq!(tree(&scratch.root()), Vec::<String>::new(), "the install root must hold nothing after a refusal");
    assert!(!scratch.root().exists(), "a refusal leaves the filesystem as it found it: not even the directories it made for the install");
    assert!(!scratch.path.join("canary").exists(), "an entry reached outside the extraction directory");
    assert!(!std::path::Path::new("/tmp/iris-browser-canary-abs").exists());
}

#[test]
fn a_good_archive_installs_with_exec_bits_restored_and_a_receipt() {
    let scratch = Scratch::new("good");
    let archive = zip(&good_items());
    let (out, fetch) = run(&scratch, archive);
    assert_eq!(out.state, INSTALLED, "{}", out.reason);
    assert_eq!(fetch.calls.get(), 1);
    let binary = out.binary.clone().unwrap();
    assert!(binary.ends_with("1.2.3.4/linux64/chrome-headless-shell"), "{}", binary.display());
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode(&binary), 0o755, "the binary's execute bits are restored");
    let dir = binary.parent().unwrap();
    assert_eq!(mode(&dir.join("ABOUT")), 0o644);
    assert_eq!(std::fs::read(dir.join("locales/en-US.pak")).unwrap(), vec![7u8; 100_000]);
    assert_eq!(std::fs::read(dir.join("locales/fr.pak")).unwrap(), b"");
    let listing = tree(&scratch.root());
    assert!(!listing.iter().any(|p| p.contains(".staging")), "the staging directory is gone: {listing:?}");
    // the receipt is exactly what the pin writes, so discovery can tell a complete install from anything else
    let receipt = std::fs::read_to_string(dir.join("INSTALLED.json")).unwrap();
    let binary_hash = hex_sha256(b"#!/bin/sh\necho 'Google Chrome for Testing 0.0.0.0'\n");
    assert_eq!(receipt, install::receipt_text(V, &pin_for(&zip(&good_items())), &binary_hash), "the receipt records the binary's own SHA-256");
    assert_eq!(install::installed_binary(&scratch.root(), V, &pin_for(&zip(&good_items()))), Some(binary));
}

#[test]
fn an_install_that_is_already_complete_downloads_nothing() {
    let scratch = Scratch::new("again");
    let archive = zip(&good_items());
    let pin = pin_for(&archive);
    let first = MemFetch::new(archive.clone());
    assert_eq!(install(&scratch.root(), V, &pin, &first, &Limits::default()).state, INSTALLED);
    let second = MemFetch::new(archive);
    let out = install(&scratch.root(), V, &pin, &second, &Limits::default());
    assert_eq!(out.state, ALREADY_INSTALLED);
    assert_eq!(second.calls.get(), 0, "nothing downloads when the build is already there");
}

#[test]
fn setuid_and_group_and_other_bits_never_survive() {
    let scratch = Scratch::new("modes");
    let mut items = good_items();
    items.push(Item::file("top/suid", b"x").with_mode(0o104_755));
    items.push(Item::file("top/wide", b"x").with_mode(0o100_666));
    items.push(Item::file("top/odd", b"x").with_mode(0o100_000));
    let (out, _) = run(&scratch, zip(&items));
    assert_eq!(out.state, INSTALLED, "{}", out.reason);
    use std::os::unix::fs::PermissionsExt;
    let dir = out.binary.unwrap().parent().unwrap().to_path_buf();
    for (name, want) in [("suid", 0o755), ("wide", 0o644), ("odd", 0o644)] {
        let m = std::fs::metadata(dir.join(name)).unwrap().permissions().mode() & 0o7777;
        assert_eq!(m, want, "{name}");
    }
}

#[test]
fn a_tampered_archive_is_refused_by_hash_and_nothing_is_installed() {
    let scratch = Scratch::new("tamper");
    let archive = zip(&good_items());
    let pin = pin_for(&archive);
    // flip one byte in the middle of the stored data: the same length, a different digest
    let mut tampered = archive.clone();
    let at = tampered.len() / 2;
    tampered[at] ^= 0x01;
    let fetch = MemFetch::new(tampered.clone());
    let out = install(&scratch.root(), V, &pin, &fetch, &Limits::default());
    assert_eq!(out.state, HASH_MISMATCH, "{}", out.reason);
    assert_eq!(out.cause.as_deref(), Some("sha256"));
    assert!(out.reason.contains(&hex_sha256(&tampered)), "the reason quotes the digest it got: {}", out.reason);
    assert!(out.reason.contains(pin.sha256));
    assert!(out.reason.contains("deleted unread"));
    assert_eq!(tree(&scratch.root()), Vec::<String>::new());
}

#[test]
fn a_tampered_archive_that_would_have_extracted_traversal_is_never_even_opened() {
    // the digest is of the GOOD archive, the bytes served are a hostile one of the same length: the hash check is first, so the
    // hostile archive is never parsed (a refusal for the hash, not for its contents)
    let scratch = Scratch::new("hashfirst");
    let good = zip(&good_items());
    let pin = pin_for(&good);
    let mut hostile = good.clone();
    // corrupt the central directory signature so the archive parser would refuse it as malformed if it ever read it
    let cd = hostile.windows(4).position(|w| w == [0x50, 0x4b, 0x01, 0x02]).unwrap();
    hostile[cd] = 0;
    let fetch = MemFetch::new(hostile);
    let out = install(&scratch.root(), V, &pin, &fetch, &Limits::default());
    assert_eq!(out.state, HASH_MISMATCH, "{}", out.reason);
}

fn hostile(extra: Vec<Item>) -> Vec<Item> {
    let mut items = good_items();
    items.extend(extra);
    items
}

#[test]
fn a_dot_dot_entry_is_refused_and_writes_nothing_outside() {
    let scratch = Scratch::new("traversal");
    let (out, _) = run(&scratch, zip(&hostile(vec![Item::file("top/../../../canary", b"pwned")])));
    assert_refused_and_nothing_left(&scratch, &out, BAD_ARCHIVE, "traversal");
    let scratch = Scratch::new("traversal2");
    let (out, _) = run(&scratch, zip(&hostile(vec![Item::file("top/a/../../b", b"x")])));
    assert_refused_and_nothing_left(&scratch, &out, BAD_ARCHIVE, "traversal");
    let scratch = Scratch::new("traversal3");
    let (out, _) = run(&scratch, zip(&hostile(vec![Item::file("../canary", b"x")])));
    assert_refused_and_nothing_left(&scratch, &out, BAD_ARCHIVE, "traversal");
}

#[test]
fn an_absolute_path_and_a_drive_letter_are_refused() {
    for (tag, name) in [("abs", "/tmp/iris-browser-canary-abs"), ("drive", "C:/Windows/x"), ("bs", "\\evil")] {
        let scratch = Scratch::new(tag);
        let (out, _) = run(&scratch, zip(&hostile(vec![Item::file(name, b"pwned")])));
        assert_refused_and_nothing_left(&scratch, &out, BAD_ARCHIVE, "absolute-path");
    }
}

#[test]
fn separators_and_stream_names_a_filesystem_would_read_differently_are_refused() {
    for (tag, name) in [("backslash", "top/a\\..\\b"), ("colon", "top/a:b"), ("nul", "top/a\u{0}b"), ("newline", "top/a\nb"), ("dotdir", "top/./a"), ("empty", "top//a"), ("trailing", "top/a.")] {
        let scratch = Scratch::new(tag);
        let (out, _) = run(&scratch, zip(&hostile(vec![Item::file(name, b"x")])));
        assert_refused_and_nothing_left(&scratch, &out, BAD_ARCHIVE, "traversal");
    }
}

#[test]
fn a_symlink_entry_is_refused_even_when_it_points_nowhere_dangerous() {
    let scratch = Scratch::new("symlink");
    let link = Item::file("top/link", b"/etc/passwd").with_mode(0o120_777).stored();
    let (out, _) = run(&scratch, zip(&hostile(vec![link])));
    assert_refused_and_nothing_left(&scratch, &out, BAD_ARCHIVE, "link");
}

#[test]
fn a_symlink_followed_by_a_file_through_it_is_refused_before_anything_is_written() {
    // the classic: a link to / (or to the parent), then `link/canary`. The plan refuses the link, so the write through it never
    // happens; nothing is created.
    let scratch = Scratch::new("symlink2");
    let items = hostile(vec![
        Item::file("top/up", b"../../..").with_mode(0o120_777).stored(),
        Item::file("top/up/canary", b"pwned"),
    ]);
    let (out, _) = run(&scratch, zip(&items));
    assert_refused_and_nothing_left(&scratch, &out, BAD_ARCHIVE, "link");
}

#[test]
fn devices_fifos_and_sockets_are_refused() {
    for (tag, mode) in [("chr", 0o020_666), ("blk", 0o060_666), ("fifo", 0o010_666), ("sock", 0o140_666)] {
        let scratch = Scratch::new(tag);
        let item = Item::file("top/dev", b"").with_mode(mode).stored();
        let (out, _) = run(&scratch, zip(&hostile(vec![item])));
        assert_refused_and_nothing_left(&scratch, &out, BAD_ARCHIVE, "special-file");
    }
}

#[test]
fn an_entry_outside_the_one_top_directory_is_refused() {
    let scratch = Scratch::new("topdir");
    let (out, _) = run(&scratch, zip(&hostile(vec![Item::file("elsewhere/x", b"x")])));
    assert_refused_and_nothing_left(&scratch, &out, BAD_ARCHIVE, "outside-top-directory");
}

#[test]
fn duplicates_case_twins_and_file_directory_clashes_are_refused() {
    let scratch = Scratch::new("dup");
    let (out, _) = run(&scratch, zip(&hostile(vec![Item::file("top/ABOUT", b"again")])));
    assert_refused_and_nothing_left(&scratch, &out, BAD_ARCHIVE, "duplicate");
    let scratch = Scratch::new("case");
    let (out, _) = run(&scratch, zip(&hostile(vec![Item::file("top/about", b"twin")])));
    assert_refused_and_nothing_left(&scratch, &out, BAD_ARCHIVE, "duplicate");
    let scratch = Scratch::new("clash");
    let (out, _) = run(&scratch, zip(&hostile(vec![Item::file("top/ABOUT/inside", b"x")])));
    assert_refused_and_nothing_left(&scratch, &out, BAD_ARCHIVE, "conflict");
}

#[test]
fn an_archive_that_carries_irises_own_receipt_name_is_refused() {
    let scratch = Scratch::new("receipt");
    let (out, _) = run(&scratch, zip(&hostile(vec![Item::file("top/INSTALLED.json", b"{}")])));
    assert_refused_and_nothing_left(&scratch, &out, BAD_ARCHIVE, "contents");
}

#[test]
fn a_file_past_the_cap_is_refused_by_its_declared_size() {
    let scratch = Scratch::new("big");
    let archive = zip(&hostile(vec![Item::file("top/huge", &vec![0u8; 300_000])]));
    let pin = pin_for(&archive);
    let fetch = MemFetch::new(archive);
    let limits = Limits { max_file_bytes: 200_000, ..Limits::default() };
    let out = install(&scratch.root(), V, &pin, &fetch, &limits);
    assert_refused_and_nothing_left(&scratch, &out, BAD_ARCHIVE, "too-large");
}

#[test]
fn the_total_is_capped_across_many_small_files() {
    let scratch = Scratch::new("total");
    let archive = zip(&hostile(vec![Item::file("top/a1", &vec![1u8; 60_000]), Item::file("top/a2", &vec![2u8; 60_000])]));
    let pin = pin_for(&archive);
    let fetch = MemFetch::new(archive);
    let limits = Limits { max_total_bytes: 200_000, ..Limits::default() };
    let out = install(&scratch.root(), V, &pin, &fetch, &limits);
    assert_refused_and_nothing_left(&scratch, &out, BAD_ARCHIVE, "too-large");
}

#[test]
fn a_header_that_lies_about_the_size_is_caught_by_counting_the_bytes_actually_produced() {
    // the headers say 10 bytes, the deflate stream inflates to a megabyte: the per-file cap is judged on the declaration (10, so it
    // passes the plan) and the real count is what stops it
    let scratch = Scratch::new("lie");
    let archive = zip(&hostile(vec![Item::file("top/bomb", &vec![0u8; 1_000_000]).lying(10)]));
    let (out, _) = run(&scratch, archive);
    assert_refused_and_nothing_left(&scratch, &out, BAD_ARCHIVE, "unreadable");
    assert!(out.reason.contains("inflates past its declared size"), "{}", out.reason);
}

#[test]
fn a_header_that_lies_the_other_way_is_refused_too() {
    let scratch = Scratch::new("lie2");
    let archive = zip(&hostile(vec![Item::file("top/short", &vec![5u8; 1000]).lying(5000)]));
    let (out, _) = run(&scratch, archive);
    assert_refused_and_nothing_left(&scratch, &out, BAD_ARCHIVE, "unreadable");
}

#[test]
fn too_many_entries_and_too_deep_a_path_are_refused() {
    let scratch = Scratch::new("many");
    let archive = zip(&hostile((0..50).map(|i| Item::file(&format!("top/f{i}"), b"x")).collect()));
    let pin = pin_for(&archive);
    let fetch = MemFetch::new(archive);
    let out = install(&scratch.root(), V, &pin, &fetch, &Limits { max_entries: 20, ..Limits::default() });
    assert_refused_and_nothing_left(&scratch, &out, BAD_ARCHIVE, "too-large");
    let scratch = Scratch::new("deep");
    let deep = format!("top/{}x", "d/".repeat(20));
    let (out, _) = run(&scratch, zip(&hostile(vec![Item::file(&deep, b"x")])));
    assert_refused_and_nothing_left(&scratch, &out, BAD_ARCHIVE, "too-large");
}

#[test]
fn an_archive_with_no_binary_or_a_non_executable_one_installs_nothing() {
    let scratch = Scratch::new("nobin");
    let items = vec![Item::dir("top/"), Item::file("top/ABOUT", b"x")];
    let (out, _) = run(&scratch, zip(&items));
    assert_refused_and_nothing_left(&scratch, &out, BAD_ARCHIVE, "contents");
    let scratch = Scratch::new("noexec");
    let items = vec![Item::dir("top/"), Item::file("top/chrome-headless-shell", b"x")];
    let (out, _) = run(&scratch, zip(&items));
    assert_refused_and_nothing_left(&scratch, &out, BAD_ARCHIVE, "contents");
}

#[test]
fn garbage_that_hashes_right_is_a_bad_archive_not_a_panic() {
    for (tag, bytes) in [("empty", Vec::new()), ("junk", vec![0x41u8; 5000]), ("short", b"PK\x05\x06".to_vec())] {
        let scratch = Scratch::new(tag);
        let (out, _) = run(&scratch, bytes);
        assert_refused_and_nothing_left(&scratch, &out, BAD_ARCHIVE, "unreadable");
    }
}

#[test]
fn a_download_that_fails_installs_nothing() {
    let scratch = Scratch::new("dlfail");
    let archive = zip(&good_items());
    let mut pin: Build = pin_for(&archive);
    pin.bytes += 1; // the server's body is now the wrong length for the pin
    let fetch = MemFetch::new(archive);
    let out = install(&scratch.root(), V, &pin, &fetch, &Limits::default());
    assert_eq!(out.state, DOWNLOAD_FAILED, "{}", out.reason);
    assert_eq!(out.cause.as_deref(), Some("length"));
    assert_eq!(tree(&scratch.root()), Vec::<String>::new());
}

#[test]
fn a_destination_that_is_not_a_complete_install_is_never_written_over() {
    let scratch = Scratch::new("exists");
    let archive = zip(&good_items());
    let pin = pin_for(&archive);
    let dest = scratch.root().join(V).join("linux64");
    std::fs::create_dir_all(&dest).unwrap();
    std::fs::write(dest.join("mine"), "keep me").unwrap();
    let fetch = MemFetch::new(archive);
    let out = install(&scratch.root(), V, &pin, &fetch, &Limits::default());
    assert_eq!(out.state, INSTALL_FAILED, "{}", out.reason);
    assert_eq!(fetch.calls.get(), 0, "nothing was downloaded");
    assert_eq!(std::fs::read_to_string(dest.join("mine")).unwrap(), "keep me");
}

#[test]
fn a_relative_install_root_is_refused() {
    let archive = zip(&good_items());
    let pin = pin_for(&archive);
    let fetch = MemFetch::new(archive);
    let out = install(std::path::Path::new("relative/browser"), V, &pin, &fetch, &Limits::default());
    assert_eq!(out.state, INSTALL_FAILED);
    assert_eq!(fetch.calls.get(), 0);
}

#[test]
fn a_tree_without_its_receipt_or_with_a_different_one_is_not_an_install() {
    let scratch = Scratch::new("receipt-check");
    let archive = zip(&good_items());
    let pin = pin_for(&archive);
    let fetch = MemFetch::new(archive);
    let out = install(&scratch.root(), V, &pin, &fetch, &Limits::default());
    let binary = out.binary.unwrap();
    let receipt = binary.parent().unwrap().join("INSTALLED.json");
    assert!(install::installed_binary(&scratch.root(), V, &pin).is_some());
    // another version asked about is not this one
    assert!(install::installed_binary(&scratch.root(), "9.9.9.9", &pin).is_none());
    std::fs::write(&receipt, "{}").unwrap();
    assert!(install::installed_binary(&scratch.root(), V, &pin).is_none(), "a different receipt is not an install");
    std::fs::remove_file(&receipt).unwrap();
    assert!(install::installed_binary(&scratch.root(), V, &pin).is_none(), "no receipt is not an install");
}

#[test]
fn an_unverified_pin_is_never_reached_by_the_installer_api_so_the_status_is_a_data_fact() {
    // `pin::build_for` is the gate (tests in pin.rs); this only documents that a Build carries its status
    let archive = zip(&good_items());
    let pin = pin_for(&archive);
    assert_eq!(pin.status, Status::Verified);
}

// ---- an install that was KILLED leaves a staging directory, and the next install sweeps it (review MED, auditor I-1) ----

fn plant_staging(root: &std::path::Path, name: &str, age_secs: u64) -> std::path::PathBuf {
    let dir = root.join(name);
    std::fs::create_dir_all(dir.join("tree")).unwrap();
    std::fs::write(dir.join("archive.zip"), vec![1u8; 4096]).unwrap();
    std::fs::write(dir.join("tree/half"), b"x").unwrap();
    std::fs::File::create(dir.join(".held")).unwrap();
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(age_secs);
    std::fs::File::open(&dir).unwrap().set_modified(old).unwrap();
    dir
}

#[test]
fn an_abandoned_staging_directory_is_swept_by_the_next_install() {
    let scratch = Scratch::new("sweep");
    std::fs::create_dir_all(scratch.root()).unwrap();
    let dead = plant_staging(&scratch.root(), ".staging-999999-deadbeef-0", 600);
    let (out, _) = run(&scratch, zip(&good_items()));
    assert_eq!(out.state, INSTALLED, "{}", out.reason);
    assert!(!dead.exists(), "the abandoned staging directory (a killed install's partial archive and tree) must be gone");
    assert!(std::fs::read_dir(scratch.root()).unwrap().flatten().all(|e| !e.file_name().to_string_lossy().starts_with(".staging-")));
}

#[test]
fn a_staging_directory_a_live_install_holds_is_never_swept() {
    let scratch = Scratch::new("sweep-live");
    std::fs::create_dir_all(scratch.root()).unwrap();
    let live = plant_staging(&scratch.root(), ".staging-1-00000000-0", 600);
    // a live install is whoever holds the lock on `.held`, whatever the directory is called or how old it is
    let held = std::fs::OpenOptions::new().read(true).write(true).open(live.join(".held")).unwrap();
    held.lock().unwrap();
    let (out, _) = run(&scratch, zip(&good_items()));
    assert_eq!(out.state, INSTALLED, "{}", out.reason);
    assert!(live.join("archive.zip").exists() && live.join("tree/half").exists(), "a staging directory with a held lock was swept");
    drop(held);
    // and the moment the holder is gone (the kernel drops the lock when a process dies) the next install takes it
    let (again, _) = run(&scratch, zip(&good_items()));
    assert_eq!(again.state, "already-installed");
    assert!(!live.exists(), "released, it is abandoned: the next install sweeps it");
}

#[test]
fn a_recent_staging_directory_and_a_symlink_named_staging_are_left_alone() {
    let scratch = Scratch::new("sweep-young");
    std::fs::create_dir_all(scratch.root()).unwrap();
    let young = plant_staging(&scratch.root(), ".staging-2-00000000-0", 0);
    let target = scratch.path.join("precious");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::write(target.join("keep"), b"keep").unwrap();
    std::fs::write(target.join("archive.zip"), b"not ours").unwrap();
    std::fs::File::create(target.join(".held")).unwrap();
    let link = scratch.root().join(".staging-3-00000000-0");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    // an OLD link, so the age rule is not what protects it: only "a symlink is never followed" does
    let aged = std::process::Command::new("touch").args(["-h", "-d", "2000-01-01"]).arg(&link).status().unwrap();
    assert!(aged.success());
    // a directory this install did not name is not touched either
    let other = scratch.root().join("not-a-staging-dir");
    std::fs::create_dir_all(&other).unwrap();
    let (out, _) = run(&scratch, zip(&good_items()));
    assert_eq!(out.state, INSTALLED, "{}", out.reason);
    assert!(young.exists(), "a directory younger than the sweep age may be a install that has only just begun");
    assert!(target.join("keep").exists() && target.join("archive.zip").exists(), "a symlink is never followed and its target never removed");
    assert!(std::fs::symlink_metadata(scratch.root().join(".staging-3-00000000-0")).is_ok(), "the link itself is left where it was");
    assert!(other.exists());
}

// ---- the tree is trusted only when no one else could have written it (auditor L-2) ----

#[test]
fn a_receipt_planted_in_a_world_writable_root_is_not_an_install() {
    use std::os::unix::fs::PermissionsExt;
    let scratch = Scratch::new("trust");
    let unshielded = |s: &Scratch, p: &iris_browser::pin::Build| install::installed_binary_with(&s.root(), V, p, false);
    let archive = zip(&good_items());
    let pin = pin_for(&archive);
    let (out, _) = run(&scratch, archive);
    assert_eq!(out.state, INSTALLED);
    let dir = out.binary.clone().unwrap().parent().unwrap().to_path_buf();
    assert!(unshielded(&scratch, &pin).is_some(), "control: the tree this user installed is trusted");
    let chmod = |p: &std::path::Path, m: u32| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    // the version directory writable by everyone, not sticky: anyone could replace the platform directory
    let version_dir = dir.parent().unwrap().to_path_buf();
    chmod(&version_dir, 0o777);
    assert!(unshielded(&scratch, &pin).is_none(), "a world-writable directory above the install");
    chmod(&version_dir, 0o755);
    // a world-writable file inside it
    chmod(&dir.join("ABOUT"), 0o666);
    assert!(unshielded(&scratch, &pin).is_none(), "a world-writable file in the install");
    chmod(&dir.join("ABOUT"), 0o644);
    // a symlink inside it
    std::os::unix::fs::symlink("/bin/sh", dir.join("planted-link")).unwrap();
    assert!(unshielded(&scratch, &pin).is_none(), "an install never holds a symlink");
    std::fs::remove_file(dir.join("planted-link")).unwrap();
    assert!(unshielded(&scratch, &pin).is_some(), "control again: restored, trusted again");
    // a receipt that records no binary hash, or a different one than the pin's, is not the receipt of this build
    let receipt = dir.join("INSTALLED.json");
    let good = std::fs::read_to_string(&receipt).unwrap();
    std::fs::write(&receipt, good.replace("\"binary_sha256\": \"", "\"binary_sha256x\": \"")).unwrap();
    assert!(unshielded(&scratch, &pin).is_none());
    std::fs::write(&receipt, &good).unwrap();
    let mut pinned = pin;
    pinned.binary_sha256 = Some("0".repeat(64).leak());
    assert!(unshielded(&scratch, &pinned).is_none(), "the receipt's binary hash must equal the pin's when the pin has one");
}

#[test]
fn an_extracted_binary_that_is_not_the_pinned_one_is_refused() {
    let scratch = Scratch::new("binhash");
    let archive = zip(&good_items());
    let mut pin = pin_for(&archive);
    pin.binary_sha256 = Some("1".repeat(64).leak());
    let fetch = MemFetch::new(archive);
    let out = install(&scratch.root(), V, &pin, &fetch, &Limits::default());
    assert_eq!(out.state, BAD_ARCHIVE, "{}", out.reason);
    assert_eq!(out.cause.as_deref(), Some("contents"));
    assert!(!scratch.root().exists());
}

#[test]
fn a_build_that_somebody_else_could_write_is_removed_before_it_is_installed_again() {
    use std::os::unix::fs::PermissionsExt;
    let scratch = Scratch::new("replace");
    let archive = zip(&good_items());
    let pin = pin_for(&archive);
    let (out, _) = run(&scratch, archive.clone());
    let dir = out.binary.unwrap().parent().unwrap().to_path_buf();
    let fetch = MemFetch::new(archive);
    let removed = format!("remove {} and run this again", dir.display());
    // above the build: its permission is corrected first, and the build still goes. The build itself: it goes, and that is all
    for (at, chmod_first) in [(dir.parent().unwrap().to_path_buf(), true), (dir.clone(), false)] {
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o777)).unwrap();
        let out = install::install_with(&scratch.root(), V, &pin, &fetch, &Limits::default(), false);
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(out.cause.as_deref(), Some("untrusted-root"), "{}", out.reason);
        assert!(out.reason.contains(&removed), "{}", out.reason);
        assert_eq!(out.reason.contains("chmod"), chmod_first, "{}", out.reason);
    }
}

#[test]
fn a_root_under_a_directory_the_trust_rule_rejects_is_refused_up_front_and_installs_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let scratch = Scratch::new("untrusted-root");
    let open_dir = scratch.path.join("open");
    std::fs::create_dir_all(&open_dir).unwrap();
    std::fs::set_permissions(&open_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    let root = open_dir.join("browser");
    let archive = zip(&good_items());
    let pin = pin_for(&archive);
    let fetch = MemFetch::new(archive);
    // the first run used to say `installed` (and the tree was never accepted); now it is refused, by name, before anything is made
    let out = install::install_with(&root, V, &pin, &fetch, &Limits::default(), false);
    assert_eq!(out.state, INSTALL_FAILED, "{}", out.reason);
    assert!(out.reason.contains("`chmod g-w,o-w`"), "{}", out.reason);
    assert_eq!(out.cause.as_deref(), Some("untrusted-root"));
    assert!(out.reason.contains("writable by everyone") && out.reason.contains("Nothing was downloaded or installed"), "{}", out.reason);
    assert_eq!(fetch.calls.get(), 0, "nothing was downloaded");
    assert!(!root.exists(), "and nothing was made");
    // a second run says the same, never the loop on 'exists and is not a complete install'
    let again = install::install_with(&root, V, &pin, &fetch, &Limits::default(), false);
    assert_eq!(again.cause.as_deref(), Some("untrusted-root"));
    // control: once the directory is private the same call installs, and what it installs is accepted
    std::fs::set_permissions(&open_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let ok = install::install_with(&root, V, &pin, &fetch, &Limits::default(), false);
    assert_eq!(ok.state, INSTALLED, "{}", ok.reason);
    assert!(install::installed_binary_with(&root, V, &pin, false).is_some());
}
