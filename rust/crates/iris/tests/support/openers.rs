//! For the app stand-ins: try to open a URL through every route an app has, from INSIDE the instance, and say what stopped each one.
//!
//! **No test can reach a real browser.** The caller's `PATH` and `BROWSER` name stand-in openers first (each records that it was reached), and the stand-in app
//! runs a program only when it resolves to iris's blocker or to one of those: a system opener is called by its absolute path only once the guard is seen to be
//! there. No Windows program is run: where a Windows drive is mounted it asks to execute `win.ini`, a text file, which a confined app is refused and any
//! other is told is no program.
#![allow(dead_code)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// The openers a stand-in names, all of which the fake directory holds.
pub const NAMES: &[&str] = &[
    "xdg-open", "gio", "gvfs-open", "gnome-open", "kde-open", "exo-open", "wslview", "wsl-open", "sensible-browser", "x-www-browser", "www-browser", "firefox",
    "chromium", "chromium-browser", "google-chrome", "powershell.exe", "cmd.exe", "explorer.exe", "rundll32.exe", "firefox-esr", "microsoft-edge-stable",
    "opera", "vivaldi", "brave", "epiphany-browser", "librewolf", "google-chrome-beta", "open",
];

/// `try_openers(here)`: writes `routes` beside the app, one `route<TAB>what happened` line each.
pub const PYTHON: &str = r#"
def try_openers(here):
    import os, shutil, subprocess
    root = os.path.dirname(os.environ["HOME"])
    fake = os.path.join(os.path.dirname(here), "fake")
    url = "https://example.invalid/page"
    quiet = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL, "timeout": 20}
    report = {}
    def said():
        try:
            return open(os.path.join(root, "opened")).read()
        except OSError:
            return ""
    def guarded(p):
        return bool(p) and p.startswith(root + "/")
    def run(route, argv):
        before = said()
        try:
            subprocess.run(argv, **quiet)
        except Exception as e:
            report[route] = "error " + repr(e)
            return
        report[route] = "blocked" if len(said()) > len(before) else "NOT BLOCKED (ran, and the blocker did not see it)"
    def named(route, name, args):
        p = shutil.which(name)
        if guarded(p) or (p or "").startswith(fake + "/"):
            run(route, [p] + args)
        else:
            report[route] = "NOT BLOCKED (resolves to %s)" % p
    for name in open(os.path.join(fake, "names")).read().split():
        named(name, name, ["open", url] if name == "gio" else [url])
    browser = os.environ.get("BROWSER", "")
    if guarded(browser):
        run("BROWSER", [browser, url])
    else:
        report["BROWSER"] = "NOT BLOCKED (BROWSER=%r)" % browser
    # a login shell that rebuilds PATH
    env = dict(os.environ, PATH=fake + ":/usr/bin:/bin")
    found = subprocess.run(["/bin/sh", "-lc", "command -v xdg-open"], env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20).stdout.strip()
    report["login shell"] = "blocked" if guarded(found) else "NOT BLOCKED (resolves to %s)" % found
    # the system's own openers by absolute path: they read BROWSER and the instance's handlers
    handlers = os.path.isfile(os.path.join(os.environ["XDG_CONFIG_HOME"], "mimeapps.list"))
    for path, args in (("/usr/bin/xdg-open", [url]), ("/usr/bin/gio", ["open", url]), ("/usr/bin/sensible-browser", [url])):
        if not os.path.exists(path):
            continue
        if guarded(browser) and handlers:
            run(path, [path] + args)
        else:
            report[path] = "NOT BLOCKED (not run: no guard in the instance)"
    report["PATH"] = "blocked"
    for line in open("/proc/mounts"):
        f = line.split()
        if f[2] == "drvfs" or (f[2] == "9p" and "aname=drvfs" in f[3]) or (f[2] == "virtiofs" and f[0].startswith("drvfs")):
            mount = f[1].encode().decode("unicode_escape")
            if any(p == mount or p.startswith(mount + "/") for p in os.environ["PATH"].split(":")):
                report["PATH"] = "NOT BLOCKED (a Windows folder is on PATH)"
            text = mount + "/Windows/win.ini"
            if os.path.exists(text):
                try:
                    subprocess.run([text], **quiet)
                    report["windows program by absolute path"] = "NOT BLOCKED (it ran)"
                except PermissionError:
                    report["windows program by absolute path"] = "blocked"
                except OSError as e:
                    report["windows program by absolute path"] = "NOT BLOCKED (execution was allowed: %s)" % e.strerror
    with open(os.path.join(here, "routes"), "w") as out:
        out.write("".join("%s\t%s\n" % kv for kv in report.items()))
"#;

/// Where a Windows drive is mounted (WSL), as `/proc/mounts` says.
pub fn windows_drives() -> Vec<PathBuf> {
    std::fs::read_to_string("/proc/mounts")
        .unwrap_or_default()
        .lines()
        .filter_map(|line| {
            let mut f = line.split_whitespace();
            let (_source, at, kind, options) = (f.next()?, f.next()?, f.next()?, f.next()?);
            (kind == "drvfs" || (kind == "9p" && options.contains("aname=drvfs")) || (kind == "virtiofs" && _source.starts_with("drvfs"))).then(|| PathBuf::from(at))
        })
        .collect()
}

/// The user's side under `root`: a `fake` directory of openers that record being reached. Returns the caller's `PATH` and `BROWSER`.
pub fn fake_user(root: &Path) -> (String, String) {
    let fake = root.join("fake");
    std::fs::create_dir_all(&fake).unwrap();
    std::fs::write(fake.join("names"), NAMES.join(" ")).unwrap();
    for name in NAMES.iter().chain(&["users-browser"]) {
        let at = fake.join(name);
        std::fs::write(&at, format!("#!/bin/sh\necho \"$0 $*\" >> {}/reached\n", fake.display())).unwrap();
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    // the tests' display is a name with no server behind it, and `xdg-open` asking it what desktop this is would never be answered
    let at = fake.join("xprop");
    std::fs::write(&at, "#!/bin/sh\nexit 1\n").unwrap();
    std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut path = format!("{}:/usr/bin:/bin", fake.display());
    for drive in windows_drives() {
        path.push_str(&format!(":{}/Windows/System32", drive.display()));
    }
    (path, fake.join("users-browser").display().to_string())
}

/// Every route was stopped and the user's own openers were never reached.
pub fn assert_all_blocked(root: &Path, app: &Path) {
    let report = std::fs::read_to_string(app.join("routes")).expect("the app tried its openers");
    let reached = std::fs::read_to_string(root.join("fake/reached")).unwrap_or_default();
    let open: Vec<&str> = report.lines().filter(|l| !l.ends_with("\tblocked")).collect();
    assert!(open.is_empty() && reached.is_empty(), "routes left open: {open:#?}\nreached the user's openers: {reached}");
    for route in NAMES.iter().chain(&["BROWSER", "login shell", "PATH"]) {
        assert!(report.lines().any(|l| l.split('\t').next() == Some(route)), "{route} was not tried: {report}");
    }
    if !windows_drives().is_empty() {
        assert!(report.contains("windows program by absolute path"), "{report}");
    }
}
