//! How the real-browser tests of this crate see the processes they started, without listing the box (P8-18's census, `iris-proc/tests/census.rs`).
//!
//! A test finds a browser by what it OWNS: the `iris-cut-` profile directory its own pass made under its private temporary directory, and the parent links of the tree below the test process itself
//! (`iris_proc::snapshot::descendants_of`, a read of `stat` by parent number, never a name). A process that is not a descendant of the test is never looked at, so a stranger's `chrome-headless-shell` cannot
//! be found, counted or signalled. A signal goes through `iris_proc::tree::kill_if_exe`, which pins the pid, reads its identity again through the pin and signals only the process whose start time is the one
//! recorded at spawn and whose `/proc/<pid>/exe` is the binary named.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::Once;
use std::time::{Duration, Instant};

use iris_proc::snapshot::{self, Snapshot};

/// Make this test process the parent of every orphan of its tree (`PR_SET_CHILD_SUBREAPER`), once. A browser killed from outside leaves renderers whose parent died; under init they would leave the tree
/// the test looks at, and "nothing is left" would read true of a process that is still running. As a subreaper the test keeps them as descendants, where the walk by parent link finds them.
pub fn adopt_orphans() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        // SAFETY: `prctl` with the option and one integer argument; the unused ones are zero as the call requires.
        let r = unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong) };
        assert_eq!(r, 0, "this process could not become a subreaper: {}", std::io::Error::last_os_error());
    });
}

/// Every live descendant of this process (by parent link, an orphan adopted by [`adopt_orphans`] included) as one identity observation each, whose command line satisfies `names`.
pub fn descendants_where(names: &dyn Fn(&Snapshot) -> bool) -> Vec<Snapshot> {
    let me = std::process::id();
    snapshot::descendants_of(me)
        .into_iter()
        .filter_map(|d| snapshot::read(d.pid).filter(|s| s.starttime == d.starttime))
        .filter(|s| s.is_running() && names(s))
        .collect()
}

/// The command line of a snapshot as words, the way a browser's one rewritten string reads: split on NUL, empty words dropped.
pub fn words(s: &Snapshot) -> Vec<String> {
    s.cmdline.as_deref().unwrap_or_default().split(|b| *b == 0).filter(|a| !a.is_empty()).map(|a| String::from_utf8_lossy(a).into_owned()).collect()
}

/// The `iris-cut-*` directories under `tmp` right now.
pub fn profile_dirs(tmp: &Path, prefix: &str) -> Vec<PathBuf> {
    std::fs::read_dir(tmp).into_iter().flatten().flatten().filter(|e| e.file_name().to_string_lossy().starts_with(prefix)).map(|e| e.path()).collect()
}

/// Wait up to `seconds` for no descendant of this process to carry `tmp` anywhere in its command line, and say what is left when the time is up.
pub fn assert_no_descendant_left(tmp: &Path, seconds: u64) {
    let needle = tmp.to_string_lossy().into_owned();
    let deadline = Instant::now() + Duration::from_secs(seconds);
    loop {
        let left = descendants_where(&|s| String::from_utf8_lossy(s.cmdline.as_deref().unwrap_or_default()).contains(needle.as_str()));
        if left.is_empty() {
            return;
        }
        assert!(Instant::now() < deadline, "processes of the cut's private root are still running: {:?}", left.iter().map(|s| (s.pid, words(s))).collect::<Vec<_>>());
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// SIGKILL the process `(pid, starttime)` recorded at spawn, if it is still that process and still runs the binary `exe`. How many were signalled (0 or 1).
pub fn kill_recorded(pid: u32, starttime: u64, exe: &Path) -> usize {
    iris_proc::tree::kill_if_exe(&[(pid, starttime)], &exe.to_string_lossy())
}
