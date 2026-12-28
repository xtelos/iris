//! The user this process runs as, for the questions a file's owner is compared with. (The uid that goes with a process's start
//! time is in [`super::snapshot`].)

/// The effective uid.
#[must_use]
pub fn effective_uid() -> u32 {
    // SAFETY: `geteuid` takes no argument and cannot fail.
    unsafe { libc::geteuid() }
}

/// The real uid.
#[must_use]
pub fn real_uid() -> u32 {
    // SAFETY: `getuid` takes no argument and cannot fail.
    unsafe { libc::getuid() }
}

/// The home directory of the current uid in `/etc/passwd`.
#[must_use]
pub fn passwd_home() -> Option<String> {
    // the owner of /proc/self is the process's uid
    let own = super::snapshot::own_uid()?;
    let text = std::fs::read_to_string("/etc/passwd").ok()?;
    text.lines().find_map(|line| {
        let f: Vec<&str> = line.split(':').collect();
        (f.len() >= 6 && f[2].parse::<u32>().ok() == Some(own)).then(|| f[5].to_string())
    })
}
