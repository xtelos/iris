//! The browser's command line, and the rule that it never carries a debugging port.
//!
//! `--remote-debugging-pipe` is the only transport (SPEC C-8, I-2): a port must be allocated and can collide, a listening
//! debug socket outlives a crash and answers any local process, and process identity (I-3) leans on there being none. So
//! [`refuse_forbidden`] runs over EVERY launch line before anything is spawned, and refuses a port, an address, a socket name,
//! the Windows handle form, the one-shot flags of T-01 and a second `--remote-debugging-pipe`. Chrome reads a switch spelled with
//! one dash or two, so the match strips both; and it reads the `=value` form and a separate-argument form alike, so only the name
//! is compared. There is no way to ask for the port: the options carry only `extra_args`, and those go through this check.

use std::path::PathBuf;

use crate::actor::DialogPolicy;

/// Chrome switches that open a second way into the browser, or that make Chrome act on its own and wait on `load`.
const FORBIDDEN: &[(&str, &str)] = &[
    ("remote-debugging-port", "a debugging port (the pipe is the only transport)"),
    ("remote-debugging-address", "a debugging address (only meaningful with a port)"),
    ("remote-debugging-socket-name", "a second, socket transport"),
    ("remote-debugging-io-pipes", "the Windows handle form of the pipe (never on Linux)"),
    ("remote-allow-origins", "a switch for the WebSocket door, which iris never opens"),
    ("screenshot", "Chrome's one-shot screenshot flag: an unbounded blind wait on `load`"),
    ("print-to-pdf", "Chrome's one-shot PDF flag: the same unbounded wait on `load`"),
    ("dump-dom", "Chrome's one-shot DOM dump: the same unbounded wait on `load`"),
];

/// What the browser reports for hover and pointer: none, as the pinned 151 does by itself. Chrome for Testing 161 headless shell reports `(hover: hover)` and
/// `(pointer: fine)` instead, which makes the hover scan return early and the page pass unexamined (the backstop in `iris-ritual`'s `verify::hover_arm` is
/// the second line), and `Emulation.setEmulatedMedia` cannot change it on either build. Hover none, any-hover none, pointer none, any-pointer none:
/// `HoverType` and `PointerType` 1 are Blink's `kNone`. A touch device (`--device`) still gets `(pointer: coarse)` from its own emulation command.
pub const NO_HOVER_BLINK_SETTINGS: &str = "primaryHoverType=1,availableHoverTypes=1,primaryPointerType=1,availablePointerTypes=1";

/// Why a launch line was refused, before any process was started.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LaunchError {
    /// An argument that opens a port or a second transport, or a one-shot flag.
    Forbidden { arg: String, why: &'static str },
    /// `--remote-debugging-pipe` was given twice (it is added once, here).
    DuplicatePipe,
    /// The browser binary does not exist.
    NoBrowser(PathBuf),
    /// The pipe or the process could not be made.
    Spawn(String),
    /// The browser started and did not answer `Browser.getVersion`.
    NotUp(String),
}

impl std::fmt::Display for LaunchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LaunchError::Forbidden { arg, why } => write!(f, "refused launch argument `{arg}`: {why}"),
            LaunchError::DuplicatePipe => write!(f, "--remote-debugging-pipe is added by iris and may not be passed again"),
            LaunchError::NoBrowser(p) => write!(f, "no browser at {}", p.display()),
            LaunchError::Spawn(e) => write!(f, "could not start the browser: {e}"),
            LaunchError::NotUp(e) => write!(f, "the browser started and did not answer: {e}"),
        }
    }
}

impl std::error::Error for LaunchError {}

/// The switch name of an argument: no leading dashes, nothing from `=` on. `None` for a positional (a URL).
fn switch_name(arg: &str) -> Option<&str> {
    let rest = arg.strip_prefix('-')?;
    let rest = rest.strip_prefix('-').unwrap_or(rest);
    Some(rest.split('=').next().unwrap_or(rest))
}

/// Refuse a port, an address, a socket, a one-shot flag or a repeated pipe flag anywhere in `args`.
pub fn refuse_forbidden(args: &[String]) -> Result<(), LaunchError> {
    for a in args {
        let Some(name) = switch_name(a) else { continue };
        let name = name.to_ascii_lowercase();
        if let Some((_, why)) = FORBIDDEN.iter().find(|(f, _)| *f == name) {
            return Err(LaunchError::Forbidden { arg: a.clone(), why });
        }
        // A switch that merely CONTAINS the word is as suspect as the exact one (a future `remote-debugging-port-v2`).
        if name.contains("debugging-port") || name.contains("debugging-address") {
            return Err(LaunchError::Forbidden { arg: a.clone(), why: "a debugging port or address" });
        }
    }
    Ok(())
}

/// The line for an APP iris launches (Electron): the pipe, a fixed ratio, no hover or pointer (as the headless browser reports none), the caller's switches and then
/// the app's folder. No `--headless`, `--no-sandbox` or `about:blank`: the app opens its own window. Refused like every other line.
pub fn app_args(extra: &[String], app_dir: Option<&str>) -> Result<Vec<String>, LaunchError> {
    let mut args = vec![
        "--remote-debugging-pipe".to_string(),
        "--force-device-scale-factor=1".to_string(),
        format!("--blink-settings={NO_HOVER_BLINK_SETTINGS}"),
    ];
    args.extend(extra.iter().cloned());
    args.extend(app_dir.map(str::to_string));
    if args.iter().filter(|a| switch_name(a) == Some("remote-debugging-pipe")).count() != 1 {
        return Err(LaunchError::DuplicatePipe);
    }
    refuse_forbidden(&args)?;
    Ok(args)
}

/// What a browser launch is asked for.
#[derive(Clone, Debug)]
pub struct LaunchOptions {
    pub exe: PathBuf,
    /// An existing, private profile directory (`iris_proc::profile::ProfileDir`).
    pub user_data_dir: PathBuf,
    pub window: (u32, u32),
    pub dpr: i64,
    /// The EXACT decimal text of a ratio past 64 bits (`measure --dpr 99999999999999999999`, P8-48c stage 4): the launch flag carries it as the Python's unbounded integer does, where `dpr`
    /// saturates. `None` for every ratio that fits.
    pub dpr_text: Option<String>,
    /// The software rasteriser flags the frozen Python turns on by default (`Browser.SWIFTSHADER_ARGS`).
    pub swiftshader: bool,
    /// Extra switches, judged by [`refuse_forbidden`] like every other.
    pub extra_args: Vec<String>,
    /// Variables set on the browser's process over the ones it inherits (`Browser::open_pipe_env`); empty for every run but a pinned sandbox's.
    pub env: Vec<(String, String)>,
    pub dialogs: DialogPolicy,
    /// How long `Browser.getVersion` may take before the browser is called not up.
    pub up_within: std::time::Duration,
    /// Keep the text of every message sent, for a test that asserts what went out (off in production).
    pub trace_sent: bool,
}

impl LaunchOptions {
    #[must_use]
    pub fn new(exe: impl Into<PathBuf>, user_data_dir: impl Into<PathBuf>) -> LaunchOptions {
        LaunchOptions {
            exe: exe.into(),
            user_data_dir: user_data_dir.into(),
            window: (1280, 800),
            dpr: 1,
            dpr_text: None,
            swiftshader: true,
            extra_args: Vec::new(),
            env: Vec::new(),
            dialogs: DialogPolicy::Dismiss,
            up_within: std::time::Duration::from_secs(20),
            trace_sent: false,
        }
    }

    /// The arguments after the program name, the exact list a launch hands the browser. Refused if any is forbidden.
    pub fn args(&self) -> Result<Vec<String>, LaunchError> {
        refuse_forbidden(&self.extra_args)?;
        if self.extra_args.iter().any(|a| switch_name(a) == Some("remote-debugging-pipe")) {
            return Err(LaunchError::DuplicatePipe);
        }
        let mut args = vec![
            "--headless".to_string(),
            "--no-sandbox".to_string(),
            "--disable-gpu".to_string(),
            "--remote-debugging-pipe".to_string(),
            format!("--user-data-dir={}", self.user_data_dir.display()),
            format!("--force-device-scale-factor={}", self.dpr_text.clone().unwrap_or_else(|| self.dpr.to_string())),
            format!("--window-size={},{}", self.window.0, self.window.1),
        ];
        if self.swiftshader {
            args.extend(["--enable-unsafe-swiftshader", "--use-gl=angle", "--use-angle=swiftshader"].map(String::from));
        }
        // ONE `--blink-settings`, ours first and the caller's after it: Chrome keeps only the LAST such flag whole and, inside one, the last of a repeated key
        // (measured on 151 and 161, both builds, 2026-12-20), so a second flag would silently drop ours and a caller's key after ours wins on purpose.
        let (blink, rest): (Vec<&String>, Vec<&String>) = self.extra_args.iter().partition(|a| switch_name(a) == Some("blink-settings"));
        let mut settings = vec![NO_HOVER_BLINK_SETTINGS.to_string()];
        settings.extend(blink.iter().filter_map(|a| a.split_once('=')).map(|(_, v)| v.to_string()).filter(|v| !v.is_empty()));
        args.push(format!("--blink-settings={}", settings.join(",")));
        args.extend(rest.into_iter().cloned());
        args.push("about:blank".to_string());
        // judged once more over the whole line: this is the list that is spawned
        refuse_forbidden(&args)?;
        Ok(args)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(extra: &[&str]) -> LaunchOptions {
        let mut o = LaunchOptions::new("/x/chrome", "/tmp/p");
        o.extra_args = extra.iter().map(|s| (*s).to_string()).collect();
        o
    }

    #[test]
    fn the_default_line_is_the_pipe_and_no_port() {
        let args = opts(&[]).args().unwrap();
        assert_eq!(args.iter().filter(|a| a.as_str() == "--remote-debugging-pipe").count(), 1);
        assert!(!args.iter().any(|a| a.contains("port")), "{args:?}");
        assert_eq!(args.last().unwrap(), "about:blank");
        assert!(args.contains(&"--window-size=1280,800".to_string()));
    }

    fn blink_flags(args: &[String]) -> Vec<&String> {
        args.iter().filter(|a| switch_name(a) == Some("blink-settings")).collect()
    }

    #[test]
    fn the_default_line_asks_for_no_hover_and_no_pointer_in_one_blink_settings_flag() {
        let args = opts(&[]).args().unwrap();
        assert_eq!(blink_flags(&args), [&format!("--blink-settings={NO_HOVER_BLINK_SETTINGS}")]);
        assert_eq!(NO_HOVER_BLINK_SETTINGS, "primaryHoverType=1,availableHoverTypes=1,primaryPointerType=1,availablePointerTypes=1");
        assert_eq!(args.last().unwrap(), "about:blank", "the URL is still last");
    }

    #[test]
    fn a_callers_blink_settings_are_merged_into_the_one_flag_after_ours_and_never_become_a_second() {
        // Chrome keeps only the LAST `--blink-settings` flag (measured on 151 and 161), so a second one would drop iris's: merge, theirs after, so a key they
        // name wins over ours (the same last-key-wins rule inside one flag, also measured).
        let args = opts(&["--blink-settings=forceDarkModeEnabled=true", "--lang=en", "-blink-settings=primaryHoverType=2,availableHoverTypes=2"]).args().unwrap();
        assert_eq!(
            blink_flags(&args),
            [&format!("--blink-settings={NO_HOVER_BLINK_SETTINGS},forceDarkModeEnabled=true,primaryHoverType=2,availableHoverTypes=2")],
            "{args:?}"
        );
        assert!(args.contains(&"--lang=en".to_string()), "the other switches are kept: {args:?}");
        assert!(!args.iter().any(|a| a == "--blink-settings=forceDarkModeEnabled=true"), "the caller's own flag is not passed on beside the merged one: {args:?}");
        // a bare flag or an empty value adds nothing and leaves no trailing comma
        let bare = opts(&["--blink-settings", "--blink-settings="]).args().unwrap();
        assert_eq!(blink_flags(&bare), [&format!("--blink-settings={NO_HOVER_BLINK_SETTINGS}")], "{bare:?}");
    }

    #[test]
    fn every_spelling_of_a_port_a_socket_or_a_one_shot_flag_is_refused() {
        for bad in [
            "--remote-debugging-port=0",
            "--remote-debugging-port",
            "--remote-debugging-port=9222",
            "-remote-debugging-port=0",
            "--REMOTE-DEBUGGING-PORT=0",
            "--remote-debugging-address=0.0.0.0",
            "--remote-debugging-socket-name=x",
            "--remote-debugging-io-pipes=3,4",
            "--remote-allow-origins=*",
            "--remote-debugging-port-v2=1",
            "--screenshot",
            "--screenshot=/tmp/x.png",
            "--print-to-pdf=/tmp/x.pdf",
            "--dump-dom",
        ] {
            let got = opts(&[bad]).args();
            assert!(matches!(got, Err(LaunchError::Forbidden { .. })), "{bad} was not refused: {got:?}");
        }
        assert_eq!(opts(&["--remote-debugging-pipe"]).args(), Err(LaunchError::DuplicatePipe));
        assert!(opts(&["--lang=en", "--hide-scrollbars"]).args().is_ok());
    }
}
