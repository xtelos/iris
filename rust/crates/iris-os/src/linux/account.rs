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

/// Is `gid` the private group of `uid`: that user's primary group, with nobody else in it (no other account has it as primary group, and
/// no other name is listed as a member)?
///
/// Read from `/etc/passwd` and `/etc/group` as text, because "nobody else" needs the whole list, which a name service need not give up
/// one question at a time. What the two files cannot show is therefore `false`: a file that cannot be read, a user or a group that is not
/// in them (one that only a network directory knows), a listed member with no local account, and a `+` or `-` line that pulls in entries
/// from elsewhere. What they cannot show and is NOT noticed: an account or a membership that another name service adds to a LOCAL group.
#[must_use]
pub fn is_private_group(uid: u32, gid: u32) -> bool {
    match (std::fs::read("/etc/passwd"), std::fs::read("/etc/group")) {
        (Ok(passwd), Ok(group)) => private_group_in(&passwd, &group, uid, gid),
        _ => false,
    }
}

/// [`is_private_group`] over the text of the two files.
fn private_group_in(passwd: &[u8], group: &[u8], uid: u32, gid: u32) -> bool {
    /// The fields of each line that is an entry, or `None` for a file that includes entries from elsewhere.
    fn entries(text: &[u8]) -> Option<Vec<Vec<&[u8]>>> {
        let mut out = Vec::new();
        for line in text.split(|&b| b == b'\n') {
            match line.first() {
                Some(b'+' | b'-') => return None,
                Some(b'#') | None => {}
                Some(_) => out.push(line.split(|&b| b == b':').collect()),
            }
        }
        Some(out)
    }
    fn number(field: &[u8]) -> Option<u32> {
        std::str::from_utf8(field).ok()?.parse().ok()
    }
    let (Some(users), Some(groups)) = (entries(passwd), entries(group)) else { return false };
    // (name, uid, primary gid) of every account
    let users: Vec<(&[u8], u32, u32)> = users.iter().filter(|f| f.len() >= 4).filter_map(|f| Some((f[0], number(f[2])?, number(f[3])?))).collect();
    let primary_is_gid = users.iter().find(|u| u.1 == uid).is_some_and(|u| u.2 == gid);
    if !primary_is_gid || users.iter().any(|u| u.2 == gid && u.1 != uid) {
        return false;
    }
    let mut listed = false;
    for f in groups.iter().filter(|f| f.len() >= 3 && number(f[2]) == Some(gid)) {
        listed = true;
        let members = f.get(3).copied().unwrap_or_default();
        for member in members.split(|&b| b == b',').map(<[u8]>::trim_ascii).filter(|m| !m.is_empty()) {
            let mut known = users.iter().filter(|u| u.0 == member).peekable();
            if known.peek().is_none() || known.any(|u| u.1 != uid) {
                return false;
            }
        }
    }
    listed
}

#[cfg(test)]
mod tests {
    use super::private_group_in;

    const PASSWD: &[u8] = b"root:x:0:0:root:/root:/bin/sh\nme:x:1000:1000:Me \xe9:/home/me:/bin/sh\nyou:x:1001:1001::/home/you:/bin/sh\n";
    const GROUP: &[u8] = b"root:x:0:\nme:x:1000:\nyou:x:1001:\nusers:x:100:me,you\n";

    #[test]
    fn my_own_group_with_nobody_else_in_it_is_private() {
        assert!(private_group_in(PASSWD, GROUP, 1000, 1000));
        // listing myself, or an alias of my own uid, adds nobody
        let passwd = [PASSWD, b"also-me:x:1000:1000::/home/me:/bin/sh\n"].concat();
        assert!(private_group_in(&passwd, b"me:x:1000:me,also-me\n", 1000, 1000));
        assert!(private_group_in(PASSWD, GROUP, 0, 0), "root's own group holds root alone");
    }

    #[test]
    fn a_group_with_anybody_else_in_it_is_shared() {
        let by_primary = [PASSWD, b"them:x:1002:1000::/home/them:/bin/sh\n"].concat();
        assert!(!private_group_in(&by_primary, GROUP, 1000, 1000), "a second account with the primary group");
        assert!(!private_group_in(PASSWD, b"me:x:1000:you\n", 1000, 1000), "a listed member");
        assert!(!private_group_in(PASSWD, b"me:x:1000:\nme2:x:1000:you\n", 1000, 1000), "a member on a second line of the same gid");
        assert!(!private_group_in(PASSWD, GROUP, 1000, 100), "a group that is not my primary one");
        assert!(!private_group_in(PASSWD, GROUP, 1000, 1001), "somebody else's own group");
        assert!(!private_group_in(PASSWD, b"root:x:0:you\n", 0, 0), "root's group with a member who is not root");
    }

    #[test]
    fn what_the_files_cannot_show_is_shared() {
        assert!(!private_group_in(PASSWD, b"root:x:0:\n", 1000, 1000), "the group is not listed");
        assert!(!private_group_in(b"root:x:0:0::/root:/bin/sh\n", GROUP, 1000, 1000), "the user is not listed");
        assert!(!private_group_in(PASSWD, b"me:x:1000:stranger\n", 1000, 1000), "a member with no local account");
        assert!(!private_group_in(&[PASSWD, b"+::::::\n"].concat(), GROUP, 1000, 1000), "accounts from elsewhere");
        assert!(!private_group_in(PASSWD, &[GROUP, b"+\n"].concat(), 1000, 1000), "groups from elsewhere");
        assert!(!private_group_in(b"", b"", 1000, 1000), "empty files");
    }
}
