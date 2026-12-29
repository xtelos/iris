# Command line

`iris --help` lists every command, and `iris <command> --help` lists its flags. This page groups them and covers the conventions they share. Examples assume a local app on port 5173.

## Conventions

- Every command except `mcp`, `checks` and `timeline` takes `--json`. Without it, a result prints as `key  value` lines. With it, the output is the same JSON an MCP tool returns.
- Any result that is not a pass exits non-zero, so `iris shoot ... && deploy` gates correctly. A usage error exits 2. See [verdicts.md](verdicts.md).
- A target URL must be `http` or `https` (`data:` and `about:blank` also work). A bare `localhost:5173` is refused with a hint to write `http://localhost:5173`.
- iris writes files only under its artifact root unless you say otherwise (below).
- Numbers are range-checked. `--dpr 9` and an absurd `--widths` entry are refused by name. `--settle` (at most 60) and `--ready-timeout` (at most 30) are clamped without a note, and `--repeat` (at most 50), `--ttl`, `--film-seconds` and the download and upload caps are clamped with the clamp said in the `reason`. A non-finite `--settle` (`nan`, `inf`) makes `shoot` and `verify` answer `unverified:unsettled`, while `observe` and `measure` read it as 0 and do not watch. A non-finite `--ready-timeout` becomes a zero wait.
- A one-shot command opens its own browser, judges, and closes it. A box-wide pool of browser slots (default `max(2, cpus / 4)`) keeps many agents from starting dozens of Chromes at once. When none frees within 30 seconds the answer is `refused:busy`, which is a refusal to look, never a pass.

## Judge a page

```sh
iris doctor                                       # what this machine can do, and the policies in force
iris ports 5173                                   # what is listening on a port
iris shoot http://localhost:5173/                 # capture a URL and judge it
iris shoot http://localhost:5173/ --out page.png  # also keep the PNG iris judged
iris shoot http://localhost:5173/ --bounce        # navigate away and back 3 times, which catches a canvas that dies on remount
iris shoot http://localhost:5173/ --repeat 10     # ten runs, worst verdict reported with the split
iris shoot http://localhost:5173/ --widths 390,768,1440
iris shoot http://localhost:5173/ --device iphone-15
iris shoot http://localhost:5173/ --settle 5 --contrast --a11y
```

`iris shoot` flags that change what iris looks at:

| Flag | Effect |
| --- | --- |
| `--settle SECONDS` | Watch the page hold still before capturing. Off by default. |
| `--ready-role R --ready-name N` or `--ready-text T` | Wait for a control or text to be present and painted. `--ready-nth` picks among several matches. Unmet in `--ready-timeout` seconds (default 5, at most 30) is `unverified:not-ready`. |
| `--window WxH` | Viewport size only, default 1280x800. |
| `--device NAME` | Emulate `iphone-se`, `iphone-15`, `pixel-8` or `ipad-mini`. |
| `--widths A,B,C` | Run at each width, report the worst. |
| `--dpr N` | Device pixel ratio, a whole number from 1 to 4, default 1 (a ratio of 2 anti-aliases away the sub-pixel seams you are looking for). |
| `--bounce` | Remount test for canvases. |
| `--contrast`, `--a11y` | Let a contrast or accessibility finding refuse the verdict. |
| `--keyboard` | Press Tab through the page and report what it cannot reach. A reading only. |
| `--stay` | Treat a redirect to another path of the same origin as `unverified:moved`. |
| `--film PATH` | Film a few seconds after the verdict (`--film-seconds`, default 3) and write a contact sheet. Never changes the verdict. |
| `--recurrence` | Let frame recurrence refuse a settle (see [verdicts.md](verdicts.md#settle-windows)). |
| `--repeat N` | Repeat and report the worst. |
| `--allow-scheme SCHEME` | Also open `file` or `view-source` targets. Repeatable. Not offered over MCP. |

The details of each check and verdict are in [verdicts.md](verdicts.md).

### Which hosts the page may reach

By default iris blackholes every host except the target's own, so a capture of your own app is deterministic rather than flaky on somebody else's CDN. Every verdict reports `blackhole`, and lists `blackholed` hosts in its `reason`, so two captures under two policies never read alike.

| Flag | Effect |
| --- | --- |
| `--allow-host HOST` | Keep the blackhole but let this host resolve. Repeatable, at most 16. A bare hostname or one `*.` wildcard over a registrable suffix. |
| `--allow-internal-hosts` | The second opt-in an internal name (`localhost`, a single-label name, `*.local`, `*.internal`) needs. |
| `--allow-all-hosts` | `shoot` and `session open` only. No blackhole: capture what a visitor gets, CDN and fonts included. |

Some allowlist entries are refused outright whatever else you pass: `*`, `*.com`, IP literals, cloud metadata names, DNS-rebinding services such as `*.nip.io`, and wildcards over shared suffixes such as `*.github.io`. A name allowlist is not a network boundary, so allow only hosts you trust.

Turning the blackhole off has two costs. A third party that throws makes the page `fail:console` (every console entry names its source URL, so you can tell whose error it was). A third party that stalls holds the page short of `readyState: complete` for 30 seconds and then reads `unverified`. `verify`, `sweep`, `prove` and `baseline` have no `--allow-all-hosts`: they always blackhole, and the first three accept `--allow-host`.

## Judge a described app

Once you have a [profile](profiles.md) for your app, these commands work by name:

```sh
iris verify myapp /               # the full ritual against one route
iris sweep myapp                  # every route in one browser, plus the pairs iris cannot tell apart
iris prove --repo myapp --route / # break the page on purpose and check iris notices
iris profiles                     # what iris knows how to look at
iris learn http://localhost:5173/ --name myapp --write   # measure an app and save a profile for it
```

`iris sweep` adds a check no single route can make: two different routes should not produce the same picture, and when they do the result lists them under `indistinct`. `iris verify` takes `--after FLOW` to replay a recorded flow before capturing, so the verdict is about a modal, a filled form or a route after a search.

`iris prove` injects five faults (`blocked-scripts`, `dialog-on-load`, `emptied-body`, `hidden-content`, `thrown-error`), and a sixth, `dead-canvas`, with `--bounce`. It checks that each one changes the verdict. Each fault gets a row:

| Row state | Meaning |
| --- | --- |
| `proven` | The verdict the fault should produce fired. |
| `outranked` | iris noticed, but an arm higher in the [order](verdicts.md#which-verdict-wins) spoke first. This counts as noticed. |
| `NOT-PROVEN` | iris broke the page and still returned `pass`. |
| `inert`, `blind`, `did-not-bite`, `could-not-inject`, `not-attempted` | The fault could not be tested on this page, or the answer says nothing about the arm. None of them counts as noticed. |

The overall `state` is `not-proven` when any fault left a `pass`, else `unverified` when any row is in the last group (with arm `unverified:budget` when the call ran out of time, and `unknown` otherwise), else `proven`. Two cases come first. A baseline that is not a `pass` ends the run as `refused:not-passing`, because a deliberate fault cannot be told from a failure already there. A browser that fails mid-run gives `unverified` with an empty `unproven` list, whatever the rows before it said, so a `NOT-PROVEN` row taken earlier does not make the run `not-proven`. So `proven` means every fault changed the verdict, including ones a higher arm took first. It does not mean each named arm fired on your app, and it says nothing about the app itself.

### Start and stop a dev server

A profile may carry a `start` command (see [profiles.md](profiles.md#the-three-powers)). Three commands use it:

```sh
iris serve myapp     # start the dev server and wait for it to answer
iris down myapp      # stop the server iris started
iris verify myapp /  # starts the server when nothing answers, judges, then stops only what it started
```

`iris sweep myapp` and `iris record --repo myapp` start and stop the server the same way. A server that was already up when one of them began is left running. A profile with no `start` never makes iris start or stop anything.

The command runs under `/bin/sh -c` in the app's checkout, which iris finds by the profile's name: `~/myapp`, else the first `~/*/myapp` (hidden directories are skipped). iris never runs a start command from another directory. It waits up to 20 seconds for the port to answer, then tears down what it started. It records the process by identity (executable and start time), so `iris down` signals only a process it still recognises.

`iris serve` answers with one of these states. Only `started` and `already-up` exit 0.

| State | Meaning |
| --- | --- |
| `started` | The server answers on the profile's port and iris recorded it. `iris down` will stop it. |
| `already-up` | Something already answers on the port. iris started and recorded nothing. |
| `refused:not-ours` | The profile has no `start`, so iris will not spawn a server for it. |
| `refused:remote` | The profile is served from another host. iris never starts or stops a remote app. |
| `refused:no-repo` | No checkout named after the profile exists at `~/NAME` or `~/*/NAME`. |
| `start-failed` | The command exited before the port answered, or could not run. The reason names the exit code and any process still holding the port. |
| `start-timeout` | The port never answered within 20 seconds. iris tore down the group it recorded, and the reason says if something still holds the port. |
| `started-unrecorded` | The server answers, but iris could not write its state file, so `iris down` cannot find it. Deliberately not a success: stop the pid in the reason yourself. |
| `unknown-repo` | No profile has that name. The reason lists the known ones. |

`iris down myapp` stops the recorded server's whole process group and, on Linux, the children that moved out of it, then checks the port. `iris down --sessions` also closes every recorded browser session, and `iris down` with neither a name nor `--sessions` exits 2 with `nothing-asked-for`.

| State | Meaning |
| --- | --- |
| `terminated` | SIGTERM was enough. |
| `killed` | SIGTERM was not enough within the timeout, and SIGKILL followed. |
| `already-gone` | The recorded process was already dead. The record is cleared. |
| `identity-unconfirmed` | The process is alive but iris cannot confirm it is the one it recorded, so it signalled nothing and kept the record. |
| `pid-reused` | The pid now belongs to a different executable or start time. iris signalled nothing. |
| `signal-unavailable` | iris decided to signal and could not (for instance a kernel without pidfd). The record stays. |
| `still-running` | SIGTERM and SIGKILL were sent and the process was still there. The record stays. |
| `port-still-held` | The recorded group is gone but something else still holds the port. `survivors` lists the pids. iris never recorded them and will not hunt them. |
| `not-recorded` | iris has no record of starting that name, so it will not go looking for a process to kill. |
| `state-unreadable` | iris cannot find or read its state file, so it cannot say whether it started the server. Run `iris doctor`. |
| `refused:remote` | The profile is a remote app. A pid means nothing on another host. |
| `refused:profile-invalid` | iris could not read what the profiles say about that name, so it cannot tell whether the app is remote, and it holds a record of a server under the name. The file was refused, sorts past the first 64, or the profiles directory could not be read (unlistable, a link to nowhere, or more files than iris lists). The server and the record are left alone. |

A refusal keeps the record. Only `terminated`, `killed` and `already-gone` count as gone, and only they exit 0.

## Look at a page without judging it

These readings mint no verdict. Each takes `--url` or `--repo` (and `--session` over MCP, or inside one process).

```sh
iris observe --url http://localhost:5173/                   # the accessibility tree pruned to what can be acted on, with a ref per control
iris look --url http://localhost:5173/ --out grid.png       # a capture with a coordinate grid and a labelled box on every ref
iris look --url http://localhost:5173/ --at 400,300         # what sits under that point
iris measure --url http://localhost:5173/ --role button --name "Save" --style color
iris measure --url http://localhost:5173/ --selector '.card'
```

`iris measure` reports each target's rect in CSS pixels of the main viewport, computed by the browser's own layout through nested frames, transforms and zoom, plus `visible`, the clipped box and any computed styles you name. It scrolls, focuses and hovers nothing. A target that is not rendered has `rect: null` and a reason.

## Baselines

```sh
iris baseline record home --url http://localhost:5173/
iris baseline compare home --url http://localhost:5173/ --out diff.png
```

Baselines live in `$XDG_STATE_HOME/iris/baselines` (`--dir` names another place). A baseline is always taken and compared with third-party hosts blackholed: when a profile's `allow_hosts` widens the target's origin, `record` and `compare` both answer `refused:widened-session`. Comparing against a name with no recorded baseline is `unverified:no-baseline`: iris will not invent a baseline from the capture in front of it. A compare that matches reads `visual-match`, and one that differs by more than the tolerance reads `fail:visual` (`--channel-tolerance` and `--pixel-fraction` set the tolerance). A baseline records the environment it was taken in (size, ratio, how the size was applied), and a compare in a different environment is `unverified:baseline-env`, never a diff of two unlike things.

## The artifact root

Every path you pass to `--out`, `--film`, a sweep's output directory, a baseline's `--dir` or a flow's save path is contained in one directory, the artifact root. It defaults to `$XDG_STATE_HOME/iris/artifacts` (`~/.local/state/iris/artifacts`), or `$IRIS_ARTIFACT_ROOT` when that is an absolute path. `iris doctor` prints it.

- A relative path lands inside the root: `--out x.png` writes `<root>/x.png`, and the result's `out` says where the file really is. Check that `out` is not null before you read the PNG.
- A refused write returns the verdict anyway, with `out: null` and an `out_error`. A file already sitting at that path is an earlier run's picture, so do not read it.
- `--outside-root` allows a path elsewhere (a relative path then means the current directory). It does not allow replacing a file that is not an iris artifact, and it never follows a symlink.
- Some places are never writable from a command even with `--outside-root`: dot-directories under your home (`~/.ssh`, `~/.config`, `~/.bashrc`), `.git`, `.github/workflows`, system directories, and files such as `authorized_keys` or shell startup files. A person who really wants one sets `IRIS_ALLOW_SENSITIVE_OUT=1` in the environment that launches iris. There is no flag and no MCP parameter for it.
- The root is created `0700` and new files `0600`.

`--outside-root` slows down a careless or prompt-injected caller. It is not a security boundary.

## Setup and maintenance commands

| Command | What it does |
| --- | --- |
| `iris browser install` | Download the pinned `chrome-headless-shell` for this platform, check it against the SHA-256 compiled into iris and install it. The only command that downloads code, and only because you typed it. |
| `iris doctor` | Browser state and version, browser slots, target policy, artifact root, profile directory and any profile file iris refused. `--media` also launches a scratch browser and reports WebCodecs, the codecs it supports and `ffmpeg` by capability. |
| `iris checks` | Prove the five page-reading checks against their planted pages. See [verdicts.md](verdicts.md). |
| `iris graduation status` | Which checks may block. |
| `iris timeline validate` | Check a recording's sidecar against its schema. See [screenplay.md](screenplay.md). |
| `iris sessions`, `iris session list` | Sessions iris is holding. |
| `iris down --sessions` | Close every recorded session on the box, whoever holds it. |

`iris browser`, `iris checks`, `iris graduation` and `iris timeline` do not appear in `iris --help`. `iris browser --help` and `iris graduation --help` print their own usage. `iris checks` takes a check name or `--list`, and `iris timeline validate [--film TAKE.mp4] SIDECAR...` prints its usage on a bad argument.

## Environment

| Variable | Effect |
| --- | --- |
| `IRIS_CHROME` | Path to the browser binary to run, instead of the installed one. Not hash-checked. A path that does not exist is an error, never a silent fallback. |
| `IRIS_ARTIFACT_ROOT` | Absolute path of the artifact root. |
| `IRIS_ALLOW_SCHEMES` | Extra URL schemes to allow (`file`, `view-source`). |
| `IRIS_SESSION_CAP` | Held sessions per iris process, default 2, 1 to 16. |
| `IRIS_BROWSER_SLOTS`, `IRIS_BROWSER_SLOT_WAIT` | One-shot browser slots (1 to 64, or `off`) and how long to wait for one (0 to 300 seconds, default 30). |
| `IRIS_UPLOAD_ROOTS` | Directories the MCP server may be told to upload from. |
| `IRIS_LIVE_RECORDING` | `1` switches on live recording over MCP. `IRIS_LIVE_WALL_CAP_S` and `IRIS_LIVE_SPOOL_CAP_BYTES` can only lower its caps (1800 seconds, 80 MiB). |
| `IRIS_MCP_MAX_CHARS` | Size at which the MCP server summarises a tool answer instead of sending it whole (default 40000). The summary says it was cut. |
| `IRIS_FFMPEG` | Absolute path of an `ffmpeg` for the post-production commands. |
| `IRIS_ALLOW_SENSITIVE_OUT` | `1` lifts the never-writable list above. |
| `IRIS_SESSIONS`, `IRIS_STATE` | Paths of the session and dev-server registry files (mostly for tests). |
| `XDG_CONFIG_HOME`, `XDG_STATE_HOME`, `XDG_DATA_HOME` | Where profiles and flows (config), sessions, baselines and artifacts (state) and the installed browser (data) live. |

Variables that widen what iris may do (`IRIS_ALLOW_SCHEMES`, `IRIS_UPLOAD_ROOTS`, `IRIS_LIVE_RECORDING`, `IRIS_ALLOW_SENSITIVE_OUT`) are read from the environment of whoever launched iris. An agent talking to the MCP server cannot set them.
