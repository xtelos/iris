//! Which failure an error number is. A caller that answers in words of its own matches on [`Errno`], so it never writes a
//! platform's numbers down; which words, and which failures share them, is the caller's.

/// The failures a caller of this crate words for itself. Everything else is `None` from [`classify`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Errno {
    /// `EAGAIN` (which is `EWOULDBLOCK`).
    Again,
    Already,
    InProgress,
    NoChild,
    BrokenPipe,
    /// The other end was shut down.
    Shutdown,
    ConnectionAborted,
    ConnectionRefused,
    ConnectionReset,
    Exists,
    NoEntry,
    IsDirectory,
    NotDirectory,
    Interrupted,
    /// `EACCES`: the file system's bits say no.
    AccessDenied,
    /// `EPERM`: the operation is not permitted.
    NotPermitted,
    NoProcess,
    TimedOut,
    /// `ELOOP`: a link where none is followed, or too many of them.
    Loop,
}

/// Which [`Errno`] the number `n` is.
#[must_use]
pub fn classify(n: i32) -> Option<Errno> {
    Some(match n {
        libc::EAGAIN => Errno::Again,
        libc::EALREADY => Errno::Already,
        libc::EINPROGRESS => Errno::InProgress,
        libc::ECHILD => Errno::NoChild,
        libc::EPIPE => Errno::BrokenPipe,
        libc::ESHUTDOWN => Errno::Shutdown,
        libc::ECONNABORTED => Errno::ConnectionAborted,
        libc::ECONNREFUSED => Errno::ConnectionRefused,
        libc::ECONNRESET => Errno::ConnectionReset,
        libc::EEXIST => Errno::Exists,
        libc::ENOENT => Errno::NoEntry,
        libc::EISDIR => Errno::IsDirectory,
        libc::ENOTDIR => Errno::NotDirectory,
        libc::EINTR => Errno::Interrupted,
        libc::EACCES => Errno::AccessDenied,
        libc::EPERM => Errno::NotPermitted,
        libc::ESRCH => Errno::NoProcess,
        libc::ETIMEDOUT => Errno::TimedOut,
        libc::ELOOP => Errno::Loop,
        _ => return None,
    })
}
