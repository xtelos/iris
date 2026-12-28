# How iris works

iris drives one pinned `chrome-headless-shell` over the DevTools protocol and turns what it sees into a verdict. This page explains the design rules that decide most of its behaviour. For the verdicts themselves see [verdicts.md](verdicts.md).

## The design rules

1. Never a false green. `unverified` is never a pass. "I could not look" must not render as "looks fine", and "I structurally cannot see this" gets its own verdict instead of being rounded down. When an edge case is ambiguous, the answer is not-pass.
2. One browser, no fallback. iris runs one `chrome-headless-shell`, chosen by the fixed order under [Which browser iris runs](#which-browser-iris-runs). It never falls back to a full Chromium or a distro Chrome on `PATH`: a fallback trades a clear "no browser" error for a mysterious hang. An override that points at nothing is an error, not a reason to try something else.
3. Never pattern-match a process. iris records the process id and start time when it spawns a browser or a dev server, and verifies them before it signals anything. A stranger's process that reuses a pid is never killed.
4. No debugging port. iris talks to Chrome over a pipe it owns, so nothing else on the machine can attach, and a browser dies with the iris process that holds it.

## What iris does that a screenshot does not

- It preflights the target. A dead or port-drifted server is the commonest failure, and pointed at one a browser can hang for many seconds with no output, which looks like a broken browser. iris says "nothing listening on :5173" within a few seconds.
- It arms the console collector before the first navigation, at the DevTools event level, so an error thrown on an early navigation cannot vanish when the page navigates.
- It says which capture policy a picture was taken under. By default every host except the target's own is blackholed, so a capture of your app is deterministic rather than flaky on somebody's CDN. Pointed at a stranger's site that is exactly backwards, so `--allow-all-hosts` exists. Every verdict reports `blackhole`, lists what the blackhole killed, and states a widened policy in its own `reason`, so two captures under two policies never read as the same claim. Widening the resolver widens reachability and accountability together: a failed request to an allowed host counts as the page's.
- It captures at a device pixel ratio of 1 by default, because a ratio of 2 anti-aliases away exactly the sub-pixel seams you are looking for.
- It bounce-tests canvases. A fresh-load screenshot structurally cannot see a canvas that stops painting on remount, so `--bounce` navigates away and back three times and re-judges. Every verdict records how many canvases were on the page at the moment iris judged, how many were bounce-tested, and which scopes (frames, shadow roots) it counted but could not look inside.
- It refuses an assertion with nothing to assert. `check text`, `count`, `attr` and `url` with no expectation would otherwise pass on every page that will ever exist, so each is `unverified:assert`. The empty string and zero are still honoured for the two equality checks, because "this field is empty" and "there are no matches" are real things to assert.
- It separates "iris cannot address this" from "the app does not have this". `observe` lists headings and landmarks for context without refs, and a check naming one is `unverified:assert`, not a `fail:assert` claiming it is absent. A control built as a `div` with an `onclick` and no role is not in the accessibility tree, so `observe` counts such elements, names them and reports `observed-partial`. It never reports a complete listing it does not have.
- It never types a credential placeholder. A flow carrying `{{user}}` or `{{pass}}` in anything that would be typed or asserted, a dialog's `text` included, is refused before anything is dispatched.
- A value typed into a field iris reads as a credential field is left out of reasons, step details, logs and saved flows, and the frames of its typing are not filmed. `flow save` also leaves out any step whose value, expectation, locator name, url or text holds that value in a spelling iris redacts, even a step taken before the field was known to be a password field. A password of eight characters or more is matched wherever it stands, a shorter one only as a whole word, and one under four characters only where it is the whole value (so `admin` still takes out a click on "Admin panel"). A session remembers the last 16 values typed into such fields. Where iris never read the field (the target was not found, say) it cannot tell, so it keeps neither the value nor a `check`'s expectation. What a page itself shows is page content: a screenshot of a page that paints a password in plain text holds it, and so does a film of it once [the shield](recording.md#typing-is-shielded) is down. A page can also build text out of what it is typed, such as a console record logged on every key. Where iris quotes such text back (console errors and console events, a dialog's message, a tab's or popup's title, an element's text or value as `check` and `wait` read it, and the text `verify` quotes from its contrast, overflow and covered-element readings), it also removes leading runs of the password: four or more characters wherever they stand, and three where they stand alone. So one or two characters can still show, and so can three inside a longer word. Only runs from the start of the password are matched, so a page that logs its middle or end is not caught, and a password under four characters is removed only where it stands as a whole word. The rule also takes ordinary page text that starts the same way (with the password `administrator1`, a page's own `admin` reads as `[redacted]`). Element names, addresses, file names and paths are not treated this way, because you act on them: they lose the whole value only, so a page that puts part of a password in a button's name or in a URL shows it there. iris remembers typed values only in the process that typed them.
- It records what the command was given, apart from that. A flow saved from a session carries the text a `type` was given into an ordinary field and the expectation a `check` of one was given, a URL with a password in it included, so a replay does what was recorded. A prompt's answer is never saved, and `flow save` says what it left out.
- A password in a URL (`http://user:password@host/`) goes to the browser as it is. Where iris prints or stores that URL (answers, errors, console and network records, the session registry, a film's sidecar) it writes `***@` in place of the userinfo, before any cut. An address the browser reports has been parsed, so iris masks what stands before the `@` in its authority and nothing else. A URL you write yourself can hold a raw `/`, `#`, `?` or `\` in its password: where what is left cannot be a host and port (`http://user:se/cret@host`) iris masks up to the last `@`, and it withholds the whole URL where the port is empty (`http://user:/cret@host`) or there is no scheme. What the browser reads as a valid URL with no userinfo is shown as it reads it, so a password that starts with digits (`http://john:12/34@host`) is printed, and so is what follows a raw `@` and then a `/`, `#` or `?` (`http://u:p@ss/ord@host.io`, shown as `http://***@ss/ord@host.io`; an email used as the user name with a number after it, `http://ann@corp.com:12/x@host.io`, reads the same way). Percent-encode such a password. The page can read its own URL, and a page that prints the password is page content, which iris reports and films as it finds it.
- It tears down cleanly and keeps the true exit status. Each browser is closed through its own process handle, terminating first and killing only if that is not enough, and the per-run profile directory is removed on the pass path and the error path alike.

## Measuring in isolation

A measuring probe runs in an isolated JavaScript world, never in the page's own. A page that redefines `JSON`, `Array.prototype`, `Element.prototype` or `innerWidth` cannot move a reading. The few reads that must run in the page's world are listed with their reason, and a world that cannot be created makes the result `unverified`, never a probe in the page's world.

## Containment

- Output paths are contained in the artifact root unless you opt out, and some locations are never writable from a tool call. See [cli.md](cli.md#the-artifact-root).
- Anything that reaches outside the page is a session-level opt-in that cannot be switched on later: tabs, downloads and uploads. See [sessions.md](sessions.md).
- Switches that widen what iris may do (extra URL schemes, upload roots, live recording) live in the environment of the person who launched iris, not in a parameter an agent can pass.
- A value typed into a credential field is never put in a reason, a step detail or a log, and a URL iris prints or stores has its userinfo written `***@`. Recording drops frames while such a value is typed (see [recording.md](recording.md#typing-is-shielded) for what that leaves in a film).

## Derived artifacts are never evidence

A film, a cut, a GIF and a timeline each name what they were derived from and carry `evidence: false`. No verdict reads one. Motion mints no verdict either: frame recurrence can make a result `unverified:unsettled`, and it never makes a `fail`. See [recording.md](recording.md).

## Proof for each check

Each page-reading check ships with a page that must fail it and a twin that must pass, and a `fail` from a check whose fixtures are missing becomes `unverified`. A check may only block a verdict after it has been right on 20 unseen pages in a row (at least 10 of them clean pages and 3 of them pages with the defect); until then its `fail` is an advisory. `iris prove` applies the same idea to your own page: it breaks it on purpose and checks that the matching verdict fires. See [verdicts.md](verdicts.md#proof-for-each-check).

## Where state lives

| What | Where |
| --- | --- |
| Profiles, flows, `credentials.json`, `sandboxes.json` | `$XDG_CONFIG_HOME/iris` (`~/.config/iris`) |
| Session and dev-server registries, baselines, artifacts | `$XDG_STATE_HOME/iris` (`~/.local/state/iris`) |
| The installed browser | `$XDG_DATA_HOME/iris/browser` (`~/.local/share/iris/browser`), installed by `iris browser install` |
| Planted check pages, the graduation ledger, the GIF encoder | Compiled into the binary |

A session registry is shared by every iris on the machine, so each record names its holder, and `close --all` means "mine". `--everyone` is for every session on this machine and will close a browser a peer is working in.

## Which browser iris runs

`iris doctor` prints the browser iris would run (`chrome_shell`), its state and its version. The choice is made before any call and never changes after a failure. The order is:

1. `IRIS_CHROME`, when set and not empty. iris runs that binary as it is and does not hash-check it. A path that does not exist is an error, and iris does not try another browser.
2. The build `iris browser install` put in `$XDG_DATA_HOME/iris/browser` (`~/.local/share/iris/browser`). Its binary is hashed against the receipt written at install, every time it is used. An install that is there but incomplete, or whose binary no longer matches its receipt, is refused with its reason and is never replaced by one of the browsers below.
3. Linux only, when nothing above applies: a `chrome-headless-shell` in Playwright's cache, `~/.cache/ms-playwright/chromium_headless_shell-*/chrome-headless-shell-linux64/chrome-headless-shell`. If several builds are there, iris takes the last in plain string order, which is the newest build while the numbers have the same number of digits. This binary is not hash-checked (iris holds no hash for those builds), so it must pass the same ownership and permission check as an installed one: the whole build directory and every directory above it. If it fails, iris refuses it, names the path and the reason, and does not try another build. Take the named write permission away (`chmod g-w,o-w` on that path), run `iris browser install`, or set `IRIS_CHROME`.

**Who may be able to write it.** For an installed build (step 2) and a Playwright build (step 3), every directory from `/` down to the build, and everything in it, must belong to you or to root, and nobody else may be able to write it. World-writable is refused (a sticky directory such as `/tmp` is allowed). Group-writable is refused unless the group is your own private group: your primary group, with no other account in it and no other listed member, as read from `/etc/passwd` and `/etc/group`. A user or group that is not in those files (one from a network directory) counts as shared. A directory that only you can pass shields what is below it. To fix a refusal, run `chmod g-w` (and `o-w`) on the path it names. A umask of `002` with a private group needs no change.

A full Chromium, a distro `chromium` and a `google-chrome` on `PATH` are never candidates. They are a different kind of binary and hang where the headless shell does not.

The pinned build is Chrome for Testing 151.0.7922.34, the one iris is developed and tested against. A browser from step 1 or 3 can be a different version. A newer Chrome can behave differently (what counts as settled, how a page lays out, what a frame reports, whether it reports a hover-capable pointer: headless 161 does where 151 does not, so iris launches every browser asking for none), so a verdict taken on one is a verdict about that browser. Read `chrome_version` in `iris doctor` before you compare results across machines.
