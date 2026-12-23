//! P8-18 acceptance 3: a panic (or an error, or a `?`) between spawn and record leaves nothing behind: no child, no profile
//! directory, no registry record.
//!
//! The Python's `Browser.start` / `open_session` needed an `except BaseException` at every step for this (P6-17, L-05 and L-06); here
//! it is the shape of the types: `Launch` owns the child guard and the directory until `commit`, and dropping it (a panic unwinding,
//! an early return) ends the child first and then removes the directory.

mod common;

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::process::Command;

use common::{running, wait_until, Root};
use iris_proc::profile::{Launch, LaunchError};
use iris_proc::supervise::{SpawnError, Spec, Supervisor};
use std::os::unix::process::CommandExt;

fn browser_args(root: &Root) -> impl FnOnce(&mut Command, &Path) + Send + 'static {
    let program = root.canary.display().to_string();
    move |cmd, dir| {
        cmd.arg0(format!("{program} --headless --user-data-dir={} about:blank", dir.display()));
    }
}

fn nothing_left(root: &Root) {
    let left: Vec<String> = std::fs::read_dir(root.tmp()).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    assert!(left.is_empty(), "the temp root still holds {left:?}");
    assert!(!root.sessions().exists(), "no registry record was ever written");
}

#[test]
fn a_panic_between_spawn_and_record_leaves_no_child_no_directory_and_no_record() {
    let root = Root::new("panic");
    let sup = Supervisor::global().unwrap();
    let seen = std::cell::Cell::new((0u32, 0u64));
    let dir_seen = std::cell::RefCell::new(String::new());
    let result = catch_unwind(AssertUnwindSafe(|| {
        let launch = Launch::begin(sup, &root.tmp(), Spec::browser(&root.canary), browser_args(&root)).expect("launch");
        let identity = launch.identity().cloned().unwrap();
        seen.set((launch.pid(), identity.starttime.unwrap()));
        *dir_seen.borrow_mut() = launch.profile_path().display().to_string();
        assert!(running(launch.pid(), identity.starttime.unwrap()), "the child is up");
        assert!(launch.profile_path().is_dir(), "and so is its directory");
        // the record would be written HERE
        panic!("between spawn and record");
    }));
    assert!(result.is_err(), "the panic propagated");
    let (pid, start) = seen.get();
    assert!(pid > 0, "the window was reached");
    // the unwind dropped the Launch: the child was ended and REAPED (it is not even a zombie), then the directory removed
    assert!(!running(pid, start));
    assert!(!Path::new(&format!("/proc/{pid}")).exists() || iris_proc::snapshot::read(pid).is_none_or(|s| s.starttime != start), "no corpse either");
    assert!(!Path::new(dir_seen.borrow().as_str()).exists());
    nothing_left(&root);
}

#[test]
fn an_error_return_between_spawn_and_record_leaves_nothing_either() {
    let root = Root::new("early-return");
    let sup = Supervisor::global().unwrap();
    fn open(root: &Root, sup: &Supervisor) -> Result<(), String> {
        let launch = Launch::begin(sup, &root.tmp(), Spec::browser(&root.canary), browser_args(root)).map_err(|e| e.to_string())?;
        let _ = launch.pid();
        Err("the record could not be written".to_string())? // an early return, as `?` does it
    }
    assert!(open(&root, sup).is_err());
    nothing_left(&root);
}

#[test]
fn a_spawn_that_fails_or_panics_removes_the_directory_it_made() {
    let root = Root::new("spawn-fails");
    let sup = Supervisor::global().unwrap();
    let missing = Launch::begin(sup, &root.tmp(), Spec::browser("/nonexistent/chrome-headless-shell"), |_, _| {});
    assert!(matches!(missing, Err(LaunchError::Spawn(SpawnError::Spawn(_)))), "{missing:?}");
    nothing_left(&root);
    let boom = Launch::begin(sup, &root.tmp(), Spec::browser(&root.canary), |_, _| panic!("configure blew up"));
    assert!(matches!(boom, Err(LaunchError::Spawn(SpawnError::Panicked(_)))), "{boom:?}");
    nothing_left(&root);
    // and the spawn thread is still there: the next launch works
    let ok = Launch::begin(sup, &root.tmp(), Spec::browser(&root.canary), browser_args(&root)).expect("the spawner survived the panic");
    let (pid, start) = (ok.pid(), ok.identity().and_then(|i| i.starttime).unwrap());
    drop(ok);
    wait_until("the dropped launch's child is gone", || !running(pid, start));
    nothing_left(&root);
}

#[test]
fn a_committed_launch_keeps_both_and_the_caller_owns_ending_them() {
    let root = Root::new("commit");
    let sup = Supervisor::global().unwrap();
    let launch = Launch::begin(sup, &root.tmp(), Spec::browser(&root.canary), browser_args(&root)).unwrap();
    let (mut child, dir) = launch.commit();
    assert!(running(child.pid(), child.identity().starttime.unwrap()) && dir.is_dir());
    let pid = child.pid();
    child.terminate(std::time::Duration::from_secs(10)).unwrap();
    assert!(!Path::new(&format!("/proc/{pid}")).exists(), "terminate reaped it");
    assert!(dir.is_dir(), "the directory is the record's now, and ending the child does not take it");
}
