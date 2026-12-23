//! The stamp (SPEC C-17): one line per answered invocation in the file `IRIS_IMPL_LOG` names, `rust` or `python`.
//!
//! Off unless the variable is set and not empty; never a result key and never on stdout or stderr. A failure to write
//! it changes nothing the caller sees (the harness, which always sets it, reads a missing line as a failure).

use std::ffi::OsStr;
use std::fs::OpenOptions;
use std::io::Write;

/// Who answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Who {
    Rust,
    Python,
}

impl Who {
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Who::Rust => "rust",
            Who::Python => "python",
        }
    }
}

/// Append `rust\n` or `python\n` to the log, in one write, when `log` names a file.
pub fn record(log: Option<&OsStr>, who: Who) {
    let Some(path) = log.filter(|p| !p.is_empty()) else { return };
    let mut options = OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    if let Ok(mut file) = options.open(path) {
        let _ = file.write_all(format!("{}\n", who.word()).as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("iris-stamp-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn one_line_per_call_appended() {
        let dir = scratch("append");
        let log = dir.join("impl.log");
        let var = OsString::from(&log);
        record(Some(&var), Who::Python);
        record(Some(&var), Who::Rust);
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "python\nrust\n");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn unset_and_empty_write_nothing() {
        let dir = scratch("off");
        record(None, Who::Rust);
        record(Some(OsStr::new("")), Who::Rust);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_unwritable_log_is_not_an_error() {
        record(Some(OsStr::new("/nonexistent-dir/impl.log")), Who::Rust);
    }
}
