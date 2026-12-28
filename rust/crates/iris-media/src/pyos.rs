//! What CPython says about an `OSError`, as far as the frozen `cut.py` and `audio_in.py` print it: the exception CLASS a failed `os.lstat` / `os.open` raises (`FileNotFoundError`,
//! `PermissionError`, ... else `OSError`), and `os.path.abspath`. A refusal carries the class name and never the message (a message holds a path and an errno text the caller did not need).

use iris_os::errno::{self, Errno};

/// The class CPython raises for `errno` (`Objects/exceptions.c`, `errnomap`): the subclasses of `OSError` it picks by errno, else `OSError` itself.
#[must_use]
pub fn class_of(n: i32) -> &'static str {
    match errno::classify(n) {
        Some(Errno::Again | Errno::Already | Errno::InProgress) => "BlockingIOError",
        Some(Errno::NoChild) => "ChildProcessError",
        Some(Errno::BrokenPipe | Errno::Shutdown) => "BrokenPipeError",
        Some(Errno::ConnectionAborted) => "ConnectionAbortedError",
        Some(Errno::ConnectionRefused) => "ConnectionRefusedError",
        Some(Errno::ConnectionReset) => "ConnectionResetError",
        Some(Errno::Exists) => "FileExistsError",
        Some(Errno::NoEntry) => "FileNotFoundError",
        Some(Errno::IsDirectory) => "IsADirectoryError",
        Some(Errno::NotDirectory) => "NotADirectoryError",
        Some(Errno::Interrupted) => "InterruptedError",
        Some(Errno::AccessDenied | Errno::NotPermitted) => "PermissionError",
        Some(Errno::NoProcess) => "ProcessLookupError",
        Some(Errno::TimedOut) => "TimeoutError",
        Some(Errno::Loop) | None => "OSError",
    }
}

/// [`class_of`] for a Rust error (an error with no errno is a plain `OSError`).
#[must_use]
pub fn class_of_error(err: &std::io::Error) -> &'static str {
    class_of(err.raw_os_error().unwrap_or(0))
}

/// `os.path.abspath(path)`: the working directory joined to a relative path, then `normpath`. `Err` is the class a failed `os.getcwd()` raises, or `ValueError` for a NUL
/// (`abspath` itself never reads the file system for an absolute path).
pub fn abspath(path: &str) -> Result<String, &'static str> {
    if path.contains('\0') {
        return Err("ValueError");
    }
    if path.starts_with('/') {
        return Ok(iris_state::contain::normpath(path));
    }
    let cwd = std::env::current_dir().map_err(|e| class_of_error(&e))?;
    let cwd = cwd.to_str().ok_or("UnicodeDecodeError")?;
    let joined = if cwd.ends_with('/') { format!("{cwd}{path}") } else { format!("{cwd}/{path}") };
    Ok(iris_state::contain::normpath(&joined))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_class_is_the_one_cpython_picks_by_errno() {
        assert_eq!(class_of(libc::ENOENT), "FileNotFoundError");
        assert_eq!(class_of(libc::EACCES), "PermissionError");
        assert_eq!(class_of(libc::ENOTDIR), "NotADirectoryError");
        assert_eq!(class_of(libc::ELOOP), "OSError", "O_NOFOLLOW on a link is a plain OSError, not a subclass");
        assert_eq!(class_of(libc::ENAMETOOLONG), "OSError");
    }

    #[test]
    fn abspath_collapses_dots_and_keeps_two_leading_slashes() {
        assert_eq!(abspath("/a/b/../c//d/.").unwrap(), "/a/c/d");
        assert_eq!(abspath("//x").unwrap(), "//x");
        assert_eq!(abspath("/").unwrap(), "/");
        assert!(abspath("rel").unwrap().ends_with("/rel"));
        assert_eq!(abspath("a\0b"), Err("ValueError"));
    }
}
