//! The kernel's own list of listening TCP sockets, read from `/proc/net/tcp` and `/proc/net/tcp6`.
//!
//! WHY IT EXISTS: `lsof -ti tcp:PORT` ends 1 with nothing on either stream both when nobody holds the port AND when it holds a port it may not look
//! at (another user's process, a service, a docker-published port, a `/proc` mounted `hidepid`). The two are different facts and `lsof` gives the same
//! bytes for both, so a caller that took the empty answer as "free" said so over a port that was held (measured: redis on 127.0.0.1:6379 under another
//! uid, `lsof -ti tcp:6379` ended 1 with no output). The two tables are world-readable and name no process, so they answer the one question `lsof`
//! cannot here: IS there a listener, whoever it is.
//!
//! This never NAMES a holder and never claims a port is free: it only says that a `LISTEN` row exists. A caller with no row still has only what
//! `lsof` said.

use std::path::{Path, PathBuf};

/// The environment variable that points the reads at another root (a test's fixture directory holding `net/tcp` and `net/tcp6`). Unset, the root is
/// `/proc`. Whoever controls the environment of an iris process already controls its `PATH` and so which `lsof` it runs, so this widens nothing.
pub const ROOT_ENV: &str = "IRIS_PROC_ROOT";

/// The TCP state column of a socket in `LISTEN`.
const LISTEN: &str = "0A";

/// The root the reads use: `$IRIS_PROC_ROOT` when it is set and not empty, else `/proc`.
#[must_use]
pub fn root() -> PathBuf {
    match std::env::var_os(ROOT_ENV) {
        Some(v) if !v.is_empty() => PathBuf::from(v),
        _ => PathBuf::from("/proc"),
    }
}

/// Does the kernel show a socket in `LISTEN` on local `port` (IPv4 or IPv6, any address)? `false` when neither table can be read (an absent `/proc`,
/// another platform): the caller then has only what `lsof` said, as it did before this module existed.
#[must_use]
pub fn is_listening(port: u16) -> bool {
    is_listening_in(&root(), port)
}

/// [`is_listening`] over the tables under `root` (`root/net/tcp`, `root/net/tcp6`).
#[must_use]
pub fn is_listening_in(root: &Path, port: u16) -> bool {
    ["tcp", "tcp6"].iter().any(|table| std::fs::read_to_string(root.join("net").join(table)).is_ok_and(|text| has_listen_row(&text, port)))
}

/// One table's text: is there a row in `LISTEN` whose local address ends in `:PORT` (four hex digits)? The first line is the header and has no hex
/// state, so it never matches; a line that does not split into the columns is skipped.
fn has_listen_row(table: &str, port: u16) -> bool {
    table.lines().skip(1).any(|line| {
        let mut cols = line.split_whitespace();
        let (Some(_slot), Some(local), Some(_remote), Some(state)) = (cols.next(), cols.next(), cols.next(), cols.next()) else { return false };
        state == LISTEN && local.rsplit_once(':').is_some_and(|(_, p)| u16::from_str_radix(p, 16) == Ok(port))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const V4: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0100007F:18EB 00000000:0000 0A 00000000:00000000 00:00000000 00000000   113        0 7311 1 0000000000000000 100 0 0 10 0\n\
   1: 0100007F:1F90 0100007F:D2F4 01 00000000:00000000 00:00000000 00000000  1000        0 9001 1 0000000000000000 20 4 30 10 -1\n";
    const V6: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 5 1 0000000000000000 100 0 0 10 0\n";

    #[test]
    fn a_listen_row_is_found_on_its_port_and_on_no_other() {
        assert!(has_listen_row(V4, 0x18EB), "6379 is listening in the fixture");
        assert!(!has_listen_row(V4, 0x1F90), "8080 is an ESTABLISHED row (01), not a listener");
        assert!(!has_listen_row(V4, 6380));
        assert!(!has_listen_row("", 6379));
        assert!(!has_listen_row("header only\n", 6379));
    }

    #[test]
    fn both_tables_are_read_and_a_missing_one_is_not_a_listener() {
        let dir = std::env::temp_dir().join(format!("iris-procnet-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("net")).unwrap();
        std::fs::write(dir.join("net/tcp"), V4).unwrap();
        assert!(is_listening_in(&dir, 6379));
        assert!(!is_listening_in(&dir, 80), "no tcp6 table yet");
        std::fs::write(dir.join("net/tcp6"), V6).unwrap();
        assert!(is_listening_in(&dir, 80), "the IPv6 table is read too");
        assert!(!is_listening_in(&dir.join("nowhere"), 80), "no tables at all is no listener, never an error");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
