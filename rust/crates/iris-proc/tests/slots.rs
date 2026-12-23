//! The slot pool shared with the frozen Python (P8-18, SPEC C-5): a slot a Python process holds is seen by the Rust, and one the Rust
//! holds is seen by the Python, in a PRIVATE slot directory (never the box's own `~/.local/state/iris/slots`).
//!
//! The Python side is the frozen `iris/slots.py` itself, run by `python3` with `PYTHONDONTWRITEBYTECODE=1` and a private `IRIS_SESSIONS`,
//! `HOME`, `TMPDIR` and XDG directories. A test needs `python3` and fails (never skips) without it. The only processes signalled are
//! ones this test spawned and holds.

use std::os::unix::fs::{symlink, DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::time::Duration;

use iris_proc::slots::{acquire, slot_dir, status, Holder, NoSlot, State};
use iris_proc::supervise::{Spec, Supervisor};

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!("iris-proc-slots-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::DirBuilder::new().mode(0o700).recursive(true).create(&dir).unwrap();
        Scratch(dir)
    }

    fn sessions(&self) -> PathBuf {
        self.0.join("sessions.json")
    }

    fn slots(&self) -> PathBuf {
        slot_dir(&self.sessions())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn wait() -> Duration {
    Duration::ZERO
}

#[test]
fn a_holder_that_is_killed_frees_its_slot_with_no_record() {
    let s = Scratch::new("killed");
    // the slot file exists once a slot has been taken and released; the holder is another process (flock(1) takes the same `flock` on slot-0 and `exec`s into `sleep`, which keeps the descriptor): it was the
    // frozen Python's `slots.acquire` before the Python tree was retired, and the kernel's rule under test is the same, the holder's death releases the lock
    drop(acquire(&s.slots(), 1, wait()).expect("a free slot"));
    let slot = s.slots().join("slot-0");
    let mut holder = std::process::Command::new("sh")
        .args(["-c", "exec 9>>\"$1\" && flock -n 9 && echo held && exec sleep 600", "sh"])
        .arg(&slot)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("sh and flock(1) start");
    let mut line = String::new();
    std::io::BufRead::read_line(&mut std::io::BufReader::new(holder.stdout.as_mut().unwrap()), &mut line).unwrap();
    assert_eq!(line.trim(), "held", "the holder took the slot");
    assert!(matches!(acquire(&s.slots(), 1, wait()), Err(NoSlot::Busy { .. })));
    holder.kill().unwrap(); // the test's own child
    holder.wait().unwrap();
    let got = acquire(&s.slots(), 1, Duration::from_secs(5)).expect("the kernel dropped the dead holder's lock");
    assert_eq!(got.index(), 0);
    assert_eq!(std::fs::metadata(&slot).map(|m| m.len()).ok(), Some(0), "no record was written");
}

#[test]
fn a_released_slot_is_free_again_and_the_file_holds_no_data() {
    let s = Scratch::new("nodata");
    let first = acquire(&s.slots(), 2, wait()).unwrap();
    let second = acquire(&s.slots(), 2, wait()).unwrap();
    drop((first, second));
    for i in 0..2 {
        let p = s.slots().join(format!("slot-{i}"));
        assert_eq!(std::fs::metadata(&p).map(|m| m.len()).ok(), Some(0), "{}: iris never writes to a slot file", p.display());
    }
    // (which one is not asserted: a fork in flight in another test thread can hold slot 0 for microseconds after its release, and
    // `acquire` takes the first slot it can lock, as the Python does)
    assert!(acquire(&s.slots(), 2, Duration::from_secs(5)).is_ok(), "both released slots are free again");
}

#[test]
fn the_slot_descriptor_is_high_and_close_on_exec_and_a_browser_never_inherits_it() {
    let s = Scratch::new("inherit");
    let slot = acquire(&s.slots(), 1, wait()).unwrap();
    assert!(slot.raw_fd().unwrap() >= 5, "fds 3 and 4 belong to --remote-debugging-pipe");
    let child = Supervisor::global().unwrap().spawn(Spec::browser("sleep"), |c| {
        c.arg("600");
    })
    .unwrap();
    for _ in 0..200 {
        if iris_proc::snapshot::read(child.pid()).is_some_and(|s| s.state == 'S') {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let leaked: Vec<String> = std::fs::read_dir(format!("/proc/{}/fd", child.pid()))
        .unwrap()
        .flatten()
        .filter_map(|e| std::fs::read_link(e.path()).ok())
        .map(|p| p.display().to_string())
        .filter(|p| p.contains("slot-"))
        .collect();
    assert!(leaked.is_empty(), "the child holds {leaked:?}");
    drop(child);
    assert!(matches!(acquire(&s.slots(), 1, wait()), Err(NoSlot::Busy { .. })), "the parent still holds it after the child is gone");
    drop(slot);
    assert!(acquire(&s.slots(), 1, Duration::from_secs(5)).is_ok());
}

#[test]
fn a_directory_that_is_not_private_or_is_a_link_is_refused_by_name_and_never_repaired_or_followed() {
    let s = Scratch::new("unsafe");
    let dir = s.slots();
    std::fs::DirBuilder::new().mode(0o755).create(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    match acquire(&dir, 2, wait()) {
        Err(NoSlot::Unavailable { reason, .. }) => assert!(reason.contains("grants access to its group or to others"), "{reason}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(std::fs::metadata(&dir).unwrap().mode() & 0o777, 0o755, "a path iris only meant to lock is not a path it chmods");
    assert!(matches!(status(&dir, 2).state, State::Unavailable(_)));
    std::fs::remove_dir(&dir).unwrap();
    // a symlink in the directory's place
    let target = s.0.join("elsewhere");
    std::fs::DirBuilder::new().mode(0o700).create(&target).unwrap();
    symlink(&target, &dir).unwrap();
    match acquire(&dir, 2, wait()) {
        Err(NoSlot::Unavailable { reason, .. }) => assert!(reason.contains("is a symlink or not a directory"), "{reason}"),
        other => panic!("{other:?}"),
    }
    assert!(std::fs::read_dir(&target).unwrap().next().is_none(), "nothing was created through the link");
}

#[test]
fn a_slot_file_that_is_not_a_private_plain_file_is_skipped_without_an_open() {
    let s = Scratch::new("badfile");
    let dir = s.slots();
    std::fs::DirBuilder::new().mode(0o700).recursive(true).create(&dir).unwrap();
    // slot-0 is a FIFO: opening one for write with no reader would block, and a device would have effects
    let fifo = std::ffi::CString::new(dir.join("slot-0").to_str().unwrap()).unwrap();
    // SAFETY: a NUL-terminated path and a mode.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    // slot-1 has a group bit
    std::fs::write(dir.join("slot-1"), b"").unwrap();
    std::fs::set_permissions(dir.join("slot-1"), std::fs::Permissions::from_mode(0o640)).unwrap();
    let got = acquire(&dir, 3, wait()).expect("slot-2 is usable");
    assert_eq!(got.index(), 2);
    drop(got);
    match acquire(&dir, 2, wait()) {
        Err(NoSlot::Unavailable { reason, .. }) => {
            assert!(reason.contains("slot-0: it is a FIFO") && reason.contains("slot-1: it grants access"), "{reason}");
        }
        other => panic!("no usable file is unavailable, never an endless wait: {other:?}"),
    }
    assert_eq!(std::fs::metadata(dir.join("slot-1")).unwrap().mode() & 0o777, 0o640, "not repaired");
}

#[test]
fn a_read_creates_nothing_and_takes_no_lock() {
    let s = Scratch::new("readonly");
    assert_eq!(status(&s.slots(), 2).state, State::NotCreated);
    assert!(!s.slots().exists(), "a status never creates the directory");
    let held = acquire(&s.slots(), 2, wait()).unwrap();
    let st = status(&s.slots(), 2);
    assert_eq!(st.holders, [Holder { slot: 0, pid: std::process::id() }]);
    // a probe that locked could make a concurrent start see a spurious busy: the slot just taken is the only one held
    assert!(acquire(&s.slots(), 2, wait()).is_ok(), "the second slot is still free after a status");
    drop(held);
}

#[test]
fn a_holder_with_a_larger_k_is_listed_beyond_k_and_never_counted_as_this_callers() {
    let s = Scratch::new("beyond");
    let _a = acquire(&s.slots(), 3, wait()).unwrap();
    let _b = acquire(&s.slots(), 3, wait()).unwrap();
    let _c = acquire(&s.slots(), 3, wait()).unwrap();
    let st = status(&s.slots(), 2);
    assert_eq!(st.holders.len(), 2);
    assert_eq!(st.beyond_k.iter().map(|h| h.slot).collect::<Vec<_>>(), [2]);
}
