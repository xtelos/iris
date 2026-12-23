//! The pin: the one browser build iris runs, per platform, and the SHA-256 compiled into the binary that verifies it.
//!
//! `PIN.json` (beside this crate's `Cargo.toml`) is the record, with how each hash was obtained; this table is what the binary
//! carries, and `tests/pin_file.rs` fails when they differ. There is no other source of a hash: nothing is read from the
//! network to decide what to trust, and nothing but this table says which archive is the right one.
//!
//! A platform whose hash was OBSERVED (downloaded from the official URL and matched against the object's own md5) but whose
//! binary could not be run or compared on this box is `Status::Observed`, and [`build_for`] REFUSES it by name: an unverified
//! platform never installs unchecked (the row's rule). Only Linux x64 is `Verified` (its extracted tree is byte-identical to the
//! chrome-headless-shell the Python suite runs).

/// The Chrome for Testing version every platform below is pinned to (and `rust/crates/iris-cdp/protocol/PIN.json`'s `chrome`).
pub const CHROME_VERSION: &str = "151.0.7922.34";

/// What is known about a pinned archive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// The archive's hash was computed and the extracted binary was compared with a binary already known to work.
    Verified,
    /// The archive's hash was computed from the official URL and matched the object's md5, and nothing more: refused by name.
    Observed,
}

/// One pinned archive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Build {
    /// Chrome for Testing's platform id (`linux64`, `mac-arm64`, `mac-x64`, `win64`).
    pub platform: &'static str,
    pub status: Status,
    /// The official HTTPS location of the archive.
    pub url: &'static str,
    /// Lower-case hex SHA-256 of the archive, 64 digits.
    pub sha256: &'static str,
    /// The archive's exact size in bytes (a download of another length is refused before it is read).
    pub bytes: u64,
    /// The one directory every entry of the archive sits under.
    pub top_dir: &'static str,
    /// The browser binary, relative to `top_dir`.
    pub binary: &'static str,
    /// Lower-case hex SHA-256 of the binary, when it was cross-checked.
    pub binary_sha256: Option<&'static str>,
}

/// Every pinned archive. The version of each is [`CHROME_VERSION`].
pub const BUILDS: &[Build] = &[
    Build {
        platform: "linux64",
        status: Status::Verified,
        url: "https://storage.googleapis.com/chrome-for-testing-public/151.0.7922.34/linux64/chrome-headless-shell-linux64.zip",
        sha256: "3cfc2bd00d1bafcf8a68dc74c9c92bb7150ddc8d26ade948a776316e1cec4f14",
        bytes: 120_231_126,
        top_dir: "chrome-headless-shell-linux64",
        binary: "chrome-headless-shell",
        binary_sha256: Some("e11fc9ce65c96313476f7ee9844b6fb6a9220fb048693cfe9eee00acf4170a9f"),
    },
    Build {
        platform: "mac-arm64",
        status: Status::Observed,
        url: "https://storage.googleapis.com/chrome-for-testing-public/151.0.7922.34/mac-arm64/chrome-headless-shell-mac-arm64.zip",
        sha256: "cb46a336dbe3d6f1339c5039c3083e4e5dd8e4379710790e34f8f4a865e2452d",
        bytes: 99_275_008,
        top_dir: "chrome-headless-shell-mac-arm64",
        binary: "chrome-headless-shell",
        binary_sha256: None,
    },
    Build {
        platform: "mac-x64",
        status: Status::Observed,
        url: "https://storage.googleapis.com/chrome-for-testing-public/151.0.7922.34/mac-x64/chrome-headless-shell-mac-x64.zip",
        sha256: "608e2b5b1815b45e8bf59c9a381412b62df3ce36f2c182bc04e22fcf04ad53ea",
        bytes: 103_580_477,
        top_dir: "chrome-headless-shell-mac-x64",
        binary: "chrome-headless-shell",
        binary_sha256: None,
    },
    Build {
        platform: "win64",
        status: Status::Observed,
        url: "https://storage.googleapis.com/chrome-for-testing-public/151.0.7922.34/win64/chrome-headless-shell-win64.zip",
        sha256: "46cc69ef55ba29268ffe32dda4192a9d2165be42c3f4e923241153d519493aea",
        bytes: 120_106_945,
        top_dir: "chrome-headless-shell-win64",
        binary: "chrome-headless-shell.exe",
        binary_sha256: None,
    },
];

/// The operating systems of the three tiers (SPEC C-3) and the two a Chrome for Testing build is not published for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Os {
    Linux,
    MacOs,
    Windows,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    X64,
    Arm64,
    Other,
}

/// A platform to ask about. A value, so a test asks the answer for Windows on ARM from any machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    pub os: Os,
    pub arch: Arch,
}

impl Target {
    /// The platform this binary was built for.
    #[must_use]
    pub fn current() -> Target {
        let os = if cfg!(target_os = "linux") {
            Os::Linux
        } else if cfg!(target_os = "macos") {
            Os::MacOs
        } else if cfg!(windows) {
            Os::Windows
        } else {
            Os::Other
        };
        let arch = if cfg!(target_arch = "x86_64") {
            Arch::X64
        } else if cfg!(target_arch = "aarch64") {
            Arch::Arm64
        } else {
            Arch::Other
        };
        Target { os, arch }
    }

    /// Parse the spelling a conformance build's `IRIS_BROWSER_PLATFORM` uses: `<os>-<arch>` (`linux-x64`, `win-arm64`, ...).
    #[must_use]
    pub fn parse(text: &str) -> Option<Target> {
        let (os, arch) = text.split_once('-')?;
        let os = match os {
            "linux" => Os::Linux,
            "mac" | "macos" => Os::MacOs,
            "win" | "windows" => Os::Windows,
            "other" => Os::Other,
            _ => return None,
        };
        let arch = match arch {
            "x64" | "x86_64" => Arch::X64,
            "arm64" | "aarch64" => Arch::Arm64,
            "other" => Arch::Other,
            _ => return None,
        };
        Some(Target { os, arch })
    }

    #[must_use]
    pub fn name(self) -> String {
        let os = match self.os {
            Os::Linux => "linux",
            Os::MacOs => "mac",
            Os::Windows => "win",
            Os::Other => "other",
        };
        let arch = match self.arch {
            Arch::X64 => "x64",
            Arch::Arm64 => "arm64",
            Arch::Other => "other",
        };
        format!("{os}-{arch}")
    }
}

/// Why no archive can be named for a platform. `state` is the refusal word (an addition to the contract, C-13).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub state: &'static str,
    pub reason: String,
}

pub const UNSUPPORTED_PLATFORM: &str = "refused:unsupported-platform";
pub const UNVERIFIED_PLATFORM: &str = "refused:unverified-platform";

/// The pinned build for `target`, or the named refusal.
///
/// * Windows on ARM and Linux on ARM: `refused:unsupported-platform`, because Chrome for Testing publishes no build to pin (C-3).
/// * Any other platform nobody can name: the same.
/// * A platform whose archive hash was observed and not cross-checked: `refused:unverified-platform`.
pub fn build_for(target: Target) -> Result<&'static Build, Refusal> {
    let id = match (target.os, target.arch) {
        (Os::Linux, Arch::X64) => "linux64",
        (Os::MacOs, Arch::Arm64) => "mac-arm64",
        (Os::MacOs, Arch::X64) => "mac-x64",
        (Os::Windows, Arch::X64) => "win64",
        (Os::Windows, Arch::Arm64) => {
            return Err(Refusal {
                state: UNSUPPORTED_PLATFORM,
                reason: "Windows on ARM is not supported: Chrome for Testing publishes no chrome-headless-shell build for it, so there is nothing iris can pin and verify".to_string(),
            });
        }
        (Os::Linux, Arch::Arm64) => {
            return Err(Refusal {
                state: UNSUPPORTED_PLATFORM,
                reason: "Linux on ARM is not supported: Chrome for Testing publishes no chrome-headless-shell build for it, so there is nothing iris can pin and verify; set IRIS_CHROME to a browser you chose".to_string(),
            });
        }
        _ => {
            return Err(Refusal {
                state: UNSUPPORTED_PLATFORM,
                reason: format!("{} is not a platform iris pins a browser for (Linux, macOS and Windows on x64 or arm64, where Chrome for Testing publishes one)", target.name()),
            });
        }
    };
    let build = BUILDS.iter().find(|b| b.platform == id).ok_or_else(|| Refusal {
        state: UNSUPPORTED_PLATFORM,
        reason: format!("no build is pinned for {id}"),
    })?;
    match build.status {
        Status::Verified => Ok(build),
        Status::Observed => Err(Refusal {
            state: UNVERIFIED_PLATFORM,
            reason: format!(
                "the {id} archive's SHA-256 was observed from the official URL but the extracted browser was never run or compared on that platform, so iris will not install it unchecked; set IRIS_CHROME to a browser you chose, or wait for the row that verifies {id}"
            ),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_hash_is_sixty_four_lower_case_hex_digits_and_every_url_is_https_for_the_pinned_version() {
        for b in BUILDS {
            assert_eq!(b.sha256.len(), 64, "{}", b.platform);
            assert!(b.sha256.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)), "{}", b.platform);
            assert!(b.url.starts_with("https://storage.googleapis.com/chrome-for-testing-public/"), "{}", b.platform);
            assert!(b.url.contains(&format!("/{CHROME_VERSION}/{}/", b.platform)), "{}", b.platform);
            assert!(b.bytes > 1_000_000);
        }
    }

    #[test]
    fn only_linux_x64_is_installable_and_windows_on_arm_is_unsupported_by_name() {
        let linux = build_for(Target { os: Os::Linux, arch: Arch::X64 }).unwrap();
        assert_eq!(linux.platform, "linux64");
        let win_arm = build_for(Target { os: Os::Windows, arch: Arch::Arm64 }).unwrap_err();
        assert_eq!(win_arm.state, "refused:unsupported-platform");
        assert!(win_arm.reason.contains("Windows on ARM"));
        let mac = build_for(Target { os: Os::MacOs, arch: Arch::Arm64 }).unwrap_err();
        assert_eq!(mac.state, "refused:unverified-platform");
        let win = build_for(Target { os: Os::Windows, arch: Arch::X64 }).unwrap_err();
        assert_eq!(win.state, "refused:unverified-platform");
        let linux_arm = build_for(Target { os: Os::Linux, arch: Arch::Arm64 }).unwrap_err();
        assert_eq!(linux_arm.state, "refused:unsupported-platform");
        let odd = build_for(Target { os: Os::Other, arch: Arch::X64 }).unwrap_err();
        assert_eq!(odd.state, "refused:unsupported-platform");
    }

    #[test]
    fn a_platform_spelling_round_trips() {
        for t in ["linux-x64", "linux-arm64", "mac-arm64", "mac-x64", "win-x64", "win-arm64"] {
            assert_eq!(Target::parse(t).unwrap().name(), t);
        }
        assert_eq!(Target::parse("plan9-x64"), None);
        assert_eq!(Target::parse("linux"), None);
    }
}
