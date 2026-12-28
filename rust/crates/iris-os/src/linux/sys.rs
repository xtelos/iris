//! The system calls `std` does not wrap, each behind a function that cannot be asked for the wrong thing.
//!
//! Two shapes are unrepresentable here on purpose:
//!
//! * **A signal 0.** [`Sig`] has `Term` and `Kill` and nothing else, so no function in this crate can be a `kill(pid, 0)` probe
//!   (SPEC "the liveness trap": on Windows that call terminates the process, and on every OS it is the form that answers "some
//!   process has this number" rather than "that process is alive"). Liveness is a read of a held handle ([`pidfd_exited`]) or of
//!   the identity pair, never a signal.
//! * **A broadcast.** `kill(-1, sig)` signals everything the user owns and `kill(0, sig)` the caller's own group; a group number
//!   below 2 is refused before the call, so a forged or truncated `pgid` cannot be one of them ([`kill_group`]).
//!
//! Every other module of this crate that makes a system call `std` does not wrap keeps its `unsafe` block beside the code that
//! needs it. The `pre_exec` closures of `spawn.rs` and the signal handlers can call nothing that allocates.

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::time::Duration;

/// A signal iris may send. There is no zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sig {
    Term,
    Kill,
}

impl Sig {
    #[must_use]
    pub fn raw(self) -> i32 {
        match self {
            Sig::Term => libc::SIGTERM,
            Sig::Kill => libc::SIGKILL,
        }
    }
}

fn einval() -> io::Error {
    io::Error::from_raw_os_error(libc::EINVAL)
}

/// A pid that can name one process: `1..=i32::MAX`.
fn pid_arg(pid: u32) -> io::Result<i32> {
    match i32::try_from(pid) {
        Ok(p) if p >= 1 => Ok(p),
        _ => Err(einval()),
    }
}

/// `pidfd_open(pid, 0)`: a descriptor that refers to THAT process and to nothing that later takes its number. Close-on-exec.
///
/// For a child iris holds unreaped this is safe at any time (the pid cannot be reused while the child is a zombie). For a pid
/// read from a record it is only the FIRST half of an identity check: the caller must read the identity AFTER the open and
/// confirm the descriptor still refers to a live pid ([`crate::pin::Pinned`]).
pub fn pidfd_open(pid: u32) -> io::Result<OwnedFd> {
    let pid = pid_arg(pid)?;
    // SAFETY: a plain system call with two integer arguments; it returns a new descriptor or -1 and touches no memory.
    let r = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `r` is a descriptor the kernel just created and nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(r as RawFd) })
}

/// The flag that makes `pidfd_send_signal` signal the process GROUP of the process the descriptor refers to (Linux 6.9; an
/// older kernel answers `EINVAL`, and [`crate::pin`] falls back).
pub const PIDFD_SIGNAL_PROCESS_GROUP: u32 = 1 << 2;

/// `pidfd_send_signal(pidfd, sig, NULL, flags)`: the signal goes to the process the descriptor refers to, or fails with `ESRCH`
/// when that process is gone, whatever has the number now.
pub fn pidfd_send_signal(fd: BorrowedFd<'_>, sig: Sig, flags: u32) -> io::Result<()> {
    // SAFETY: four integer-or-null arguments (`siginfo` NULL means "as if sent by kill"); no memory is read or written.
    let r = unsafe { libc::syscall(libc::SYS_pidfd_send_signal, fd.as_raw_fd(), sig.raw(), std::ptr::null::<libc::siginfo_t>(), flags) };
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// Wait up to `timeout` for the process behind a pidfd to have EXITED (it need not be reaped: a zombie has exited). `Ok(true)`
/// is "has exited", `Ok(false)` is "still running when the wait ended". This is the liveness read of a held handle.
pub fn pidfd_wait_exit(fd: BorrowedFd<'_>, timeout: Duration) -> io::Result<bool> {
    let end = std::time::Instant::now() + timeout;
    loop {
        let left = end.saturating_duration_since(std::time::Instant::now());
        // round UP so a 100 microsecond wait is not a zero-length poll, and cap below c_int
        let ms = i32::try_from(left.as_millis() + u128::from(left.subsec_nanos() % 1_000_000 != 0)).unwrap_or(i32::MAX);
        let mut p = libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: `p` is one valid `pollfd` that outlives the call, and the count says so.
        let r = unsafe { libc::poll(&raw mut p, 1, ms) };
        if r < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if r > 0 {
            return Ok(p.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0);
        }
        if std::time::Instant::now() >= end {
            return Ok(false);
        }
    }
}

/// `kill(-pgid, sig)`: the whole group. Refused (`EINVAL`) for a group number below 2: `-1` would be a broadcast and `1` is the
/// init group. ONLY safe while something iris holds keeps `pgid` from being reused: an unreaped group leader (its zombie keeps
/// the number allocated), or a pidfd re-checked immediately before ([`crate::pin::Pinned::signal`]).
pub fn kill_group(pgid: u32, sig: Sig) -> io::Result<()> {
    let target = group_target(pgid)?;
    // SAFETY: two integer arguments; `target` is at most -2, never a broadcast or the caller's own group.
    let r = unsafe { libc::kill(target, sig.raw()) };
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// The argument `kill` takes for the group `pgid`: its negation, or `EINVAL` for a number below 2 (or past `pid_t`). Pure, so its test
/// (and a mutation of it) sends nothing: a broken guard here would be a broadcast.
fn group_target(pgid: u32) -> io::Result<i32> {
    match i32::try_from(pgid) {
        Ok(g) if g >= 2 => Ok(-g),
        _ => Err(einval()),
    }
}

/// `prctl(PR_SET_PDEATHSIG, sig)` for the CALLING thread's future children's behalf: the signal is sent to THIS process when
/// the thread that created it dies (not when the process does; SPEC C-24). Called in the child between `fork` and `exec`.
pub fn set_parent_death_signal(sig: Sig) -> io::Result<()> {
    // SAFETY: `prctl` with the option and one integer argument; the unused ones are zero as the call requires.
    let r = unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, sig.raw() as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong) };
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// The parent-death signal currently set on the calling process (`PR_GET_PDEATHSIG`), `0` for none.
pub fn parent_death_signal() -> io::Result<i32> {
    let mut sig: libc::c_int = 0;
    // SAFETY: the second argument is a pointer to one `c_int` that lives across the call.
    let r = unsafe { libc::prctl(libc::PR_GET_PDEATHSIG, &raw mut sig as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong) };
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(sig) }
}

/// Is SIGCHLD set to `SIG_IGN` in this process? Then the kernel reaps every child the moment it exits, so an exited child does NOT hold
/// its pid: a pid iris believes it holds (the premise of a signal to a group by number) is free for anything to take.
pub fn sigchld_is_ignored() -> io::Result<bool> {
    // SAFETY: a zeroed `sigaction` is a valid out-parameter; a null new action only reads the old one.
    let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
    if unsafe { libc::sigaction(libc::SIGCHLD, std::ptr::null(), &raw mut old) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(old.sa_sigaction == libc::SIG_IGN)
}

/// Make sure SIGCHLD is NOT ignored, setting it back to its default when it is. Returns whether it had to repair it. A launcher can
/// leave `SIG_IGN` behind (it is inherited across `exec`, and `std` does not reset it), and under it every wait answers `ECHILD`
/// and a supervised child's number is not pinned by its zombie (`docs/gotchas/sessions-processes-state.md`). Called before every spawn.
pub fn ensure_sigchld_not_ignored() -> io::Result<bool> {
    if !sigchld_is_ignored()? {
        return Ok(false);
    }
    // SAFETY: a zeroed `sigaction` with the handler set to the default and an empty mask.
    let mut new: libc::sigaction = unsafe { std::mem::zeroed() };
    new.sa_sigaction = libc::SIG_DFL;
    unsafe { libc::sigemptyset(&raw mut new.sa_mask) };
    if unsafe { libc::sigaction(libc::SIGCHLD, &raw const new, std::ptr::null_mut()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if sigchld_is_ignored()? {
        return Err(io::Error::other("SIGCHLD is ignored and could not be reset"));
    }
    Ok(true)
}

/// Mark every descriptor from 3 up close-on-exec except those in `keep` (sorted ascending): `close_range(.., CLOSE_RANGE_CLOEXEC)` on
/// a kernel that has it (5.11), else `fcntl(F_SETFD)` over the table. Marking (not closing) leaves `std`'s own exec-status pipe
/// working. Allocates nothing: it runs in the forked child before the exec.
pub fn cloexec_all_but(keep: &[i32]) -> io::Result<()> {
    const CLOSE_RANGE_CLOEXEC: libc::c_uint = 4;
    let mut from: u32 = 3;
    let range = |first: u32, last: u32| -> io::Result<()> {
        if first > last {
            return Ok(());
        }
        // SAFETY: three integer arguments; a descriptor range and a flag.
        let r = unsafe { libc::syscall(libc::SYS_close_range, first, last, CLOSE_RANGE_CLOEXEC) };
        if r == 0 {
            return Ok(());
        }
        // an older kernel (ENOSYS, EINVAL): walk the table instead, as far as it can go
        // SAFETY: `sysconf` takes an integer name.
        let max = u32::try_from(unsafe { libc::sysconf(libc::_SC_OPEN_MAX) }).unwrap_or(1024).min(1 << 20);
        for fd in first..=last.min(max) {
            // SAFETY: `fcntl(F_GETFD/F_SETFD)` on a number that may not be open (then it fails with EBADF, which is fine).
            unsafe {
                let flags = libc::fcntl(fd as i32, libc::F_GETFD);
                if flags >= 0 {
                    libc::fcntl(fd as i32, libc::F_SETFD, flags | libc::FD_CLOEXEC);
                }
            }
        }
        Ok(())
    };
    for &k in keep {
        if k >= 3 {
            let k = k as u32;
            if k >= from {
                range(from, k - 1)?;
                from = k + 1;
            }
        }
    }
    range(from, u32::MAX)
}

/// A per-process limit [`limit_at_most`] can lower: the two a tool child gets (the Python's `_limits`) and, since D-20a, the third.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rlimit {
    /// `RLIMIT_FSIZE`: the largest file the process may write (a write past it ends in `SIGXFSZ`, or `EFBIG` where that is ignored).
    FileSize,
    /// `RLIMIT_CORE`: the largest core dump.
    Core,
    /// `RLIMIT_DATA`: the most private writable memory the process may map (the heap, anonymous mappings and thread stacks; NOT file-backed code and not reserved address space, which `RLIMIT_AS` would
    /// count). An allocation past it fails with `ENOMEM`, so the program's own `malloc` returns null and it ends by its own error path (D-20a, P8-48).
    Data,
}

/// `setrlimit(which, (n, n))` with `n` the SMALLER of `value` and the hard limit the process inherited. Called in the child between `fork` and `exec`, so it allocates nothing.
///
/// The frozen Python sets `(cap, cap)` and a hard limit below the cap makes `setrlimit` fail (`EPERM`), which is `spawn-failed`. Using the smaller value is never looser than the caller asked for and
/// never fails for that reason (P8-48 plan, coordinator question 6).
pub fn limit_at_most(which: Rlimit, value: u64) -> io::Result<()> {
    let resource = match which {
        Rlimit::FileSize => libc::RLIMIT_FSIZE,
        Rlimit::Core => libc::RLIMIT_CORE,
        Rlimit::Data => libc::RLIMIT_DATA,
    };
    let mut now = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: `now` is one valid `rlimit` that outlives the call; `getrlimit` is async-signal-safe.
    if unsafe { libc::getrlimit(resource, &raw mut now) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let n = (value as libc::rlim_t).min(now.rlim_max);
    let new = libc::rlimit { rlim_cur: n, rlim_max: n };
    // SAFETY: `new` is one valid `rlimit`; `setrlimit` is async-signal-safe.
    if unsafe { libc::setrlimit(resource, &raw const new) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Put `SIGXFSZ` back to its default action (terminate). `std` resets `SIGPIPE` in a child and nothing else, so a parent that ignores `SIGXFSZ` would hand `SIG_IGN` down through `exec` and a write past
/// `RLIMIT_FSIZE` would fail with `EFBIG` instead of ending the writer; CPython's `Popen` restores it (`restore_signals`), and a tool child must too. Async-signal-safe: runs in the child.
pub fn sigxfsz_to_default() -> io::Result<()> {
    // SAFETY: a zeroed `sigaction` with the default handler and an empty mask; `sigaction` and `sigemptyset` are async-signal-safe.
    unsafe {
        let mut dfl: libc::sigaction = std::mem::zeroed();
        dfl.sa_sigaction = libc::SIG_DFL;
        libc::sigemptyset(&raw mut dfl.sa_mask);
        if libc::sigaction(libc::SIGXFSZ, &raw const dfl, std::ptr::null_mut()) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// What `execve` is given, built BEFORE the fork (it allocates; the child may not): the path, the argument vector and the environment as NUL-terminated strings with the pointer arrays that name them.
///
/// This exists because `Command` ends in `execvp`, which on `ENOEXEC` runs the file through `/bin/sh` (glibc, and the man page says so): a mode-755 text file would be executed as a shell script where the
/// Python's `Popen` fails. [`ExecImage::exec`] calls `execve` itself and returns the errno, so such a file is a spawn error and no shell is ever started.
pub struct ExecImage {
    /// Owns every string the two pointer arrays point into; its buffers do not move when this struct does.
    strings: Vec<std::ffi::CString>,
    argv: Vec<*const libc::c_char>,
    envp: Vec<*const libc::c_char>,
}

// SAFETY: the pointers point into `strings`, which the same value owns and never mutates, so the image is as shareable as the strings are.
unsafe impl Send for ExecImage {}
unsafe impl Sync for ExecImage {}

impl ExecImage {
    /// `argv[0]` is `program` itself and the path is `program`. A NUL in any string, or a variable name that is empty or holds `=`, is `EINVAL`.
    pub fn new<'a>(program: &std::ffi::OsStr, args: impl IntoIterator<Item = &'a std::ffi::OsStr>, envs: impl IntoIterator<Item = (&'a std::ffi::OsStr, &'a std::ffi::OsStr)>) -> io::Result<ExecImage> {
        use std::os::unix::ffi::OsStrExt;
        let cstr = |bytes: &[u8]| std::ffi::CString::new(bytes).map_err(|_| einval());
        let mut strings = vec![cstr(program.as_bytes())?];
        for a in args {
            strings.push(cstr(a.as_bytes())?);
        }
        let n_args = strings.len();
        for (k, v) in envs {
            let name = k.as_bytes();
            if name.is_empty() || name.contains(&b'=') {
                return Err(einval());
            }
            let mut entry = name.to_vec();
            entry.push(b'=');
            entry.extend_from_slice(v.as_bytes());
            strings.push(cstr(&entry)?);
        }
        let mut argv: Vec<*const libc::c_char> = strings[..n_args].iter().map(|s| s.as_ptr()).collect();
        argv.push(std::ptr::null());
        let mut envp: Vec<*const libc::c_char> = strings[n_args..].iter().map(|s| s.as_ptr()).collect();
        envp.push(std::ptr::null());
        Ok(ExecImage { strings, argv, envp })
    }

    /// `execve(path, argv, envp)`. Returns ONLY when it failed, with the error (`ENOEXEC` for a file that is not a program, `ENOENT`, `EACCES`, ...). Async-signal-safe: allocates nothing.
    #[must_use]
    pub fn exec(&self) -> io::Error {
        // SAFETY: `strings[0]` is a NUL-terminated path and both arrays are NULL-terminated arrays of NUL-terminated strings that live as long as `self`; `execve` is async-signal-safe.
        unsafe {
            libc::execve(self.strings[0].as_ptr(), self.argv.as_ptr(), self.envp.as_ptr());
        }
        io::Error::last_os_error()
    }
}

static INTERRUPTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

extern "C" fn note_interrupt(_sig: libc::c_int) {
    INTERRUPTED.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// A watch for the operator's interrupt (SIGINT, ctrl-C) over one stretch of work that has a child to answer for. While it is alive the signal
/// does not end the process: it sets a flag [`interrupted`] reads, so the work can tear down what it started and THEN [`die_by_interrupt`]. This
/// is what the frozen Python's `except BaseException` around `servers.start` does with a `KeyboardInterrupt`. Dropping it puts the previous
/// disposition back.
pub struct InterruptWatch {
    old: libc::sigaction,
}

impl InterruptWatch {
    /// Install the watch. The flag is cleared, so a stale interrupt of an earlier stretch is never read as this one's.
    pub fn install() -> io::Result<InterruptWatch> {
        INTERRUPTED.store(false, std::sync::atomic::Ordering::SeqCst);
        // SAFETY: a zeroed `sigaction` is a valid value to fill in; the handler is an `extern "C"` function that only stores to an atomic
        // (async-signal-safe), and `old` receives the previous action so `drop` can restore it.
        unsafe {
            let mut new: libc::sigaction = std::mem::zeroed();
            new.sa_sigaction = note_interrupt as *const () as usize;
            libc::sigemptyset(&raw mut new.sa_mask);
            let mut old: libc::sigaction = std::mem::zeroed();
            if libc::sigaction(libc::SIGINT, &raw const new, &raw mut old) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(InterruptWatch { old })
        }
    }
}

impl Drop for InterruptWatch {
    fn drop(&mut self) {
        // SAFETY: restores the action `install` read; the pointer is to a live `sigaction`.
        unsafe {
            libc::sigaction(libc::SIGINT, &raw const self.old, std::ptr::null_mut());
        }
    }
}

/// Has the operator interrupted since [`InterruptWatch::install`]?
#[must_use]
pub fn interrupted() -> bool {
    INTERRUPTED.load(std::sync::atomic::Ordering::SeqCst)
}

/// End THIS process the way an unhandled interrupt does: default disposition back, SIGINT to itself, so the parent shell reads 130. Never
/// returns. The one place this crate signals its own process.
pub fn die_by_interrupt() -> ! {
    // SAFETY: restores the default action and raises the signal on the calling thread; `raise` takes one integer.
    unsafe {
        let mut dfl: libc::sigaction = std::mem::zeroed();
        dfl.sa_sigaction = libc::SIG_DFL;
        libc::sigemptyset(&raw mut dfl.sa_mask);
        libc::sigaction(libc::SIGINT, &raw const dfl, std::ptr::null_mut());
        libc::raise(libc::SIGINT);
    }
    std::process::exit(130)
}

/// The caller's thread id (`gettid`), for a test that has to say which thread did what.
#[must_use]
pub fn thread_id() -> u32 {
    // SAFETY: `gettid` takes nothing and cannot fail.
    unsafe { libc::syscall(libc::SYS_gettid) as u32 }
}

/// How many CPUs are online (`_SC_NPROCESSORS_ONLN`), `None` when the system will not say.
#[must_use]
pub fn online_cpus() -> Option<usize> {
    // SAFETY: `sysconf` takes an integer name and returns a number.
    let cpus = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) };
    usize::try_from(cpus).ok().filter(|n| *n >= 1)
}

/// How many clock ticks make a second (`_SC_CLK_TCK`), the unit of the times in the process table. Not positive when the system
/// will not say.
#[must_use]
pub fn clock_ticks_per_second() -> i64 {
    // SAFETY: `sysconf` takes an integer name and returns a number.
    #[allow(clippy::useless_conversion)]
    i64::from(unsafe { libc::sysconf(libc::_SC_CLK_TCK) })
}

/// The kernel's name for itself (`uname`'s `sysname`), `None` when it will not say or the name is empty or not UTF-8.
#[must_use]
pub fn system_name() -> Option<String> {
    // SAFETY: `uname` fills the whole struct it is given and nothing else; a zeroed `utsname` is a valid initial value (arrays of `c_char`).
    let mut u: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut u) } != 0 {
        return None;
    }
    let bytes: Vec<u8> = u.sysname.iter().take_while(|c| **c != 0).map(|c| *c as u8).collect();
    let name = String::from_utf8(bytes).ok()?;
    (!name.is_empty()).then_some(name)
}

/// The number of the signal that ended a child, `None` when it exited by itself.
#[must_use]
pub fn terminating_signal(status: std::process::ExitStatus) -> Option<i32> {
    std::os::unix::process::ExitStatusExt::signal(&status)
}

/// Has this child exited? Does NOT reap it, so its number stays its own. `None` when it cannot be asked (something else reaped it).
#[must_use]
pub fn child_has_exited_unreaped(pid: u32) -> Option<bool> {
    // SAFETY: `siginfo_t` is plain data that `waitid` fills; zeroed is a valid initial value.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // SAFETY: the pointer is to a live `siginfo_t`; the options only observe the child.
    let r = unsafe { libc::waitid(libc::P_PID, pid, &mut info, libc::WEXITED | libc::WNOHANG | libc::WNOWAIT) };
    if r != 0 {
        return None;
    }
    // SAFETY: reading `si_pid` of a filled siginfo; zero means no child changed state.
    Some(unsafe { info.si_pid() } != 0)
}

/// Read what is already in a pipe without ever blocking on it, at most `cap` bytes. Nothing for no pipe.
#[must_use]
pub fn read_available(pipe: Option<&impl AsFd>, cap: usize) -> Vec<u8> {
    let Some(fd) = pipe.map(|p| p.as_fd().as_raw_fd()) else { return Vec::new() };
    let mut out = Vec::new();
    let mut buf = [0u8; 65536];
    while out.len() < cap {
        let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        // SAFETY: one valid pollfd, zero timeout.
        let ready = unsafe { libc::poll(&mut pfd, 1, 0) };
        if ready <= 0 || pfd.revents & (libc::POLLIN | libc::POLLHUP) == 0 {
            break;
        }
        let want = buf.len().min(cap - out.len());
        // SAFETY: `buf` holds at least `want` bytes and `fd` is an open pipe end the caller's borrow keeps open.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), want) };
        if n <= 0 {
            break;
        }
        out.extend_from_slice(&buf[..n as usize]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_group_below_two_or_past_pid_t_is_refused_before_any_call_and_the_rest_is_negated() {
        for bad in [0u32, 1, 0x8000_0000, u32::MAX] {
            assert_eq!(group_target(bad).unwrap_err().raw_os_error(), Some(libc::EINVAL), "{bad}");
        }
        assert_eq!(group_target(2).unwrap(), -2);
        assert_eq!(group_target(4242).unwrap(), -4242);
        assert_eq!(group_target(0x7FFF_FFFF).unwrap(), -0x7FFF_FFFF);
    }

    #[test]
    fn no_pid_below_one_names_a_process() {
        for bad in [0u32, 0x8000_0000, u32::MAX] {
            assert!(pid_arg(bad).is_err(), "{bad}");
        }
        assert_eq!(pid_arg(1).unwrap(), 1);
    }
}
