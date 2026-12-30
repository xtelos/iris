# Profiles

`iris shoot URL` works on any URL with no setup. A profile is how you tell iris about an app you check often: which port it serves on, which routes matter, how long it takes to mount, which third-party hosts it needs and, if you want, how to start it. With a profile, `iris verify myapp /` and `iris sweep myapp` work by name.

iris ships no profiles of its own, and nothing about any app is compiled in. You describe your own apps in files only you can write.

## A first profile

The quickest start is to let iris measure the app and write the file:

```sh
iris learn http://localhost:5173/ --name myapp --write
```

`learn` crawls same-origin links (`--depth`, `--max-routes` and `--max-seconds` bound it), films each route for a few seconds to measure how long it takes to mount (`--samples` and `--film-seconds` set how many films and how long), prints the evidence, and with `--write` saves `~/.config/iris/profiles/myapp.json` with mode `0600`. It never replaces a file without `--force`. Read the evidence it prints rather than trusting the stanza, and add routes the crawl cannot find (an app that routes by button, not by link) with `--route PATH`. A file `learn` writes is always format 1 and local.

Or write the file yourself. This describes a local app on port 5173:

```json
{
  "format": 1,
  "name": "demo",
  "port": 5173,
  "routes": ["/", "/about.html"],
  "settle": 0,
  "allow_hosts": ["cdn.example.com"],
  "ready_by_route": { "/": { "role": "button", "name": "Save" } },
  "ready_timeout": 5
}
```

Save it as `~/.config/iris/profiles/demo.json`, then:

```sh
iris profiles --repo demo      # what iris understood
iris verify demo /about.html   # one route
iris sweep demo                # every route, in one browser
```

## Where profiles live and how they are checked

A profile is a JSON file named `<name>.json` in `$XDG_CONFIG_HOME/iris/profiles` (`~/.config/iris/profiles` by default). iris reads the directory on every call, including inside a running MCP server, so a file you write or edit is seen by the next call with no restart. At most 64 files are read.

A profile file is untrusted input to a tool that opens browsers, so iris is strict about it. A file that fails any of these is skipped, never half-loaded, and listed with its reason by `iris doctor`:

- It is a regular file (iris opens it without following a symlink), owned by the user running iris, not writable by group or others, and at most 64 KiB.
- It is UTF-8 JSON, one object, with no duplicate key.
- `format` is `1` (or `2` for a file that uses a power or names an app, below), `name` matches the file name, and every key is in the known set. An unknown key, a wrong type or an out-of-range number is refused. A key that would run something or say where the app lives (`start`, `host`, `login` and similar names) is refused in a format 1 file with a sentence that says why.
- Hosts in `allow_hosts` pass the same validator `--allow-host` uses. A profile file cannot opt in to internal hosts.

A call that names a profile whose file was refused answers `refused:no-profile` (or `unknown-repo` from `iris serve`), and the reason names the skipped file and its first problem. A refused file never turns into a pass.

## Keys

`format`, `name` and `port` are required, except that an [app profile](#a-desktop-app-iris-launches) has no `port`. Everything else has a default.

| Key | Meaning |
| --- | --- |
| `name` | Letters, digits, `-` and `_`, starting with a letter or digit, at most 32 characters. Must equal the file name without `.json`. |
| `port` | The port the app serves on, 1 to 65535. A format 1 file is always `http://localhost`. |
| `routes` | Routes `sweep` visits and `verify` accepts. At most 64, each at most 256 characters, none repeated. |
| `canvas_routes` | Routes that get the remount (bounce) test on every `verify`. Each must also be in `routes`. |
| `settle` | Seconds to watch the page hold still before judging, at most 60. Set it only after measuring the app's mount time: a budget shorter than the mount ends on whatever intermediate frame happened to be quiet. See [verdicts.md](verdicts.md#settle-windows). |
| `ready`, `ready_by_route`, `ready_timeout` | A control (`{"role": ..., "name": ...}`, with an optional `nth`) or text (`{"text": ...}`) that must be present and painted before the capture is judged. `ready_by_route` maps a route to its own condition, at most 64 routes. The timeout defaults to 5 seconds and is at most 30. Unmet is `unverified:not-ready`. |
| `allow_hosts` | Third-party hosts the app needs under the blackhole, such as a font or auth host. At most 16. Named in every verdict's `reason`. |
| `contrast`, `a11y` | Turn the contrast or accessibility check on for this app. |
| `stay` | Treat a redirect to another path as `unverified:moved`. |
| `scrolls_horizontally` | The app is designed to scroll sideways, so overflow is not a finding. |
| `recur` | Let frame recurrence refuse a settle. |
| `optional_requests` | Exact request paths whose 404 is waived. At most 32. |
| `aliases` | Groups of 2 to 16 routes that are meant to be the same page, so `sweep` does not report them as indistinguishable. At most 16 groups. |
| `states` | Named states: `{"name", "route", "flow"}`, a route plus a recorded [flow](sessions.md#flows) that opens a modal, a populated form or a panel. At most 16. `iris prove --state NAME` proves the checks against it, and `verify --after FLOW` judges it. |

The result of every command that takes a profile says which declaration it was taken under (`profile_source`, which is `local` for a file). A call that names only a URL (`iris shoot http://localhost:5173/`) takes the `allow_hosts` of the profile that serves that origin and says so in its `reason`, but not its `ready` or its routes. `iris doctor` lists under `collisions` any two profiles that claim the same origin.

## The three powers

Three things a profile can do make iris run a program, dial another host or type a credential, so a format 1 file may not do them. A file that says `"format": 2` may carry any of them:

| Power | Keys | What it does |
| --- | --- | --- |
| Start a dev server | `start` | A shell command (at most 512 characters, no surrounding whitespace) that brings the app up. |
| Serve from another host | `host`, `scheme`, `remote` | `host` is a bare host name or IPv4 address (no scheme, port, path, wildcard or IPv6 literal). `scheme` is `http` (the default) or `https`. |
| Sign in | `login` | `{"route", "flow", "cred"}`: the route the sign-in form is on, the name of a recorded flow in your flows directory, and the key of an entry in `credentials.json`. |

A format 2 file with none of these keys is refused ("reads format 1 only"), and a format 1 file with any of them is refused. Everything else in a format 2 file is the same set of keys as above.

### Start a dev server

```json
{
  "format": 2,
  "name": "demo-serve",
  "port": 5174,
  "routes": ["/", "/about.html"],
  "start": "python3 -m http.server 5174 --bind 127.0.0.1"
}
```

`start` is any shell command (`npm run dev` is the usual one). With it, `iris serve demo-serve` brings the server up, `iris verify demo-serve /` starts it when nothing answers on the port and stops only what it started, and `iris down demo-serve` stops it. iris runs the command in the app's checkout, which it finds by the profile's name: `~/demo-serve`, else the first `~/*/demo-serve`. Without a checkout of that name it answers `refused:no-repo` and runs nothing. The states `serve` and `down` can answer are in [cli.md](cli.md#start-and-stop-a-dev-server). A profile with no `start` never makes iris start or stop anything.

### Serve from another host

```json
{
  "format": 2,
  "name": "remote-demo",
  "host": "app.demo.test",
  "scheme": "https",
  "remote": true,
  "port": 443,
  "routes": ["/", "/pricing"]
}
```

A remote profile points iris at an app on another machine. Remoteness is declared twice on purpose: a `host` that is not this box needs `"remote": true` beside it, and `"remote": true` needs a host that is not this box. Either one alone is refused, so no single edit can turn a remote app into a local one or the reverse. `localhost` and the loopback addresses count as this box.

iris can look at a remote app and will not manage one. A remote profile can never carry `start`, and `iris serve` and `iris down` answer `refused:remote` for it, because a process id means nothing on another host and the only thing iris could signal would be a stranger's process here. `iris verify remote-demo /` and `iris sweep remote-demo` judge it like any other profile. With no DNS entry for `app.demo.test` the verdict is `unreachable`, which is what this example gives.

### Sign in

```json
{
  "format": 2,
  "name": "demo-login",
  "host": "console.demo.test",
  "scheme": "https",
  "remote": true,
  "port": 443,
  "routes": ["/dashboard"],
  "login": { "route": "/sign-in", "flow": "demo-sign-in.json", "cred": "demo-login" }
}
```

The file never holds a user name or a password. `flow` is the file name of a flow in your flows directory (`~/.config/iris/flows/demo-sign-in.json`, with the `.json`; the name is used as written), whose steps type the `{{user}}` and `{{pass}}` placeholders, and `cred` names an entry of `~/.config/iris/credentials.json`:

```json
{ "demo-login": { "user": "someone@example.test", "password": "..." } }
```

Write the sign-in flow by hand: `iris flow save` refuses a step that types into a credential field or holds a placeholder, and it never replaces a flow that carries one. It must end in a `check` that only the signed-in app can satisfy, such as `visible` on a heading, `text` with an `expected` value, `count` or `attr`. A flow with no check, or one whose last check is `console_clean`, `not_blank`, `url`, `network_ok` or `hidden`, is refused before any credential is read, because it could not tell being signed in from being bounced back to the sign-in page.

A key with no entry, or an entry without a non-empty `user` and `password`, is a refusal. iris never signs in as nobody and photographs the logged-out shell. The sign-in replay stops at the first step that did not work, so a missed username field never goes on to type the password, and a typed value never reaches a reason, a step detail or a log.

A login needs `"scheme": "https"` in every profile, local or remote. The guard below proves who wrote the file, not who answers on the port, and a password typed over plain http would go in cleartext to whatever holds it.

### The guard

A file that uses a power is judged on more than the file. It is loaded only when all of these hold:

- The file is yours, not writable by group or others, and not a symlink, and its real path lies inside the profiles directory.
- The profiles directory is a real directory, owned by you and not writable by group or others (`chmod 700` it), and not itself a symlink: its real path must be its parent's real path plus its own name. The guard does not look at the directories above it.
- The platform can say who owns a file. Where it cannot, the powers are refused rather than assumed safe.

A file that fails is refused whole. It is never loaded with the power dropped, because a dropped `host` would quietly turn a remote app into a localhost one and the verdict would be about the wrong place. `iris doctor` lists every file that uses a power under `powers`, with `guard: passed` or `guard: refused` and the reason. This is the `invalid` row for a file in a directory that is too open (path shortened):

```
demo-serve.json | start | uses start, and a profile file may use that only from a guarded location: the profiles directory ~/.config/iris/profiles is writable by group or others (mode 0775): chmod 700 it. The whole file is refused, never loaded without start
```

## A desktop app iris launches

A fourth power, `app`, says the name is not served at a port: it is an Electron app that iris launches itself, over the debugging pipe, into a throwaway instance. It names a program iris runs, so it needs `"format": 2` and passes the guard above. No command-line flag or MCP argument can grant it.

```json
{
  "format": 2,
  "name": "desk",
  "app": {
    "exec": "/path/to/app/node_modules/electron/dist/electron",
    "dir": "/path/to/app",
    "origin": "myapp://app/",
    "isolate": ["MYAPP_HOME"]
  },
  "ready": {"text": "Welcome"},
  "ready_timeout": 120
}
```

`origin` is the one `scheme://host/` iris attaches to, navigates in and judges. `isolate` names the app's own state variables, each pointed into the throwaway folder along with `HOME`, `TMPDIR` and the XDG directories. `ready` (or `ready_by_route`) is required, so a start-up screen is never judged as the app; `ready_timeout` defaults to 90 seconds and is at most 180. The app gets none of the caller's environment except `PATH`, `USER`, `LOGNAME`, `LANG`, `SHELL` and the display. iris needs `DISPLAY`, and the app opens a real window. Linux only.

An app profile takes `routes`, `settle`, `ready*`, `allow_hosts`, `optional_requests`, `stay` and `scrolls_horizontally`. Two things run it: `iris verify NAME ROUTE`, which judges one screen of a fresh copy, and a [held session](#holding-an-app-open), which lets you click through screens. `verify` takes `--settle`, `--out`, `--outside-root`, `--stay`, `--allow-host`, `--allow-internal-hosts` and `--json`. Everything else is refused by name, and no other verb can use the profile. The host blackhole covers the app's pages, not what its own main process or background services send.

When the run ends, every process that names the throwaway folder is ended (a detached background service included) and the folder is removed. SIGINT, SIGTERM and SIGHUP do the same. A repeated SIGTERM or SIGHUP does not cut it short (a second ctrl-C does). After a SIGKILL of iris the service and the folder stay until the next app run removes them. A helper that the app handed an environment without the folder is found only through its parent, so it is missed if the app exits before iris does.

`iris profiles` lists an app profile with `kind` `app` and `verbs` `verify` and `session open`. iris takes the first window of `origin` it sees, so an app that shows a start-up screen in a window of its own on that origin has that window judged.

### An app cannot open your browser

For every process of the instance, under `verify` and a held session alike:

- stand-ins for `xdg-open`, `gio open`, `wslview`, `open`, the common browser names and, for WSL, `powershell.exe`, `cmd.exe`, `explorer.exe` and `rundll32.exe` come first on `PATH`, also in a login shell. They open nothing;
- `BROWSER` names a stand-in, and the instance's own desktop handlers take `http`, `https`, `ftp`, `mailto` and HTML, so `/usr/bin/xdg-open` and `/usr/bin/gio` called by path reach it too;
- on WSL, nothing under a share of the Windows host (the drives and the driver store, over `drvfs`, `9p` or `virtiofs`) can be executed, by any path (Linux's Landlock, which a process cannot shed), and those folders are left off `PATH`. A kernel without it gets no app launched, and neither does a WSL where iris recognises no mounted drive (automount turned off included). A setuid program inside the app does not elevate there.

This is not a sandbox against an app that means to get out. These stay open: a Linux browser run by its absolute path; a browser or opener under a name iris has no stand-in for, or one started through `flatpak run` or `snap run`; a process that builds its own environment and then runs one; on WSL, a Windows program first copied into the Linux filesystem, or handed to `/init` by hand; and a request to a service outside the instance that opens things itself.

### Holding an app open

Over MCP, `iris_open {"repo": "NAME", "route": "/"}` launches the app, waits for the route's readiness condition and keeps the window. `iris_observe`, `iris_act`, `iris_check`, `iris_wait`, `iris_pause`, `iris_measure`, `iris_snap`, `iris_flow` with `action: "save"` and `iris_close` then work on it as on any [session](sessions.md). From a shell, `iris session open --repo NAME --route /` probes (opens and closes), `--hold` keeps the app until Ctrl-C or the TTL, and `iris session list` and `iris session close` work from any process.

The session is held to the profile's `origin`. An app iris cannot guard is not held: one whose Electron has no Navigation API, or whose documents have an opaque origin (a custom scheme not registered as `standard`). `verify` still runs it. A click or a script that asks the window to navigate elsewhere is cancelled and answered `refused:target`. A window that got elsewhere without asking the page (the app's main process loading another address) is not read, photographed or driven: every verb but close answers `refused:target`. A new window the app opens is reported and closed, never followed.

A held app refuses by name: `look`, `tabs`, `baseline`, `upload`, a recording, `act` with `steps`, `flow run`, `snap` at another size, and every open option that changes the window or reaches outside the page (`device`, `window`, `dpr`, `keep_tabs`, `allow_downloads`, `allow_uploads`, `allow_all_hosts`). The app is still a real program on your machine: a request its own processes send is sent.

A held app ends on close, when its TTL runs out, when its server ends or is signalled, and, after a SIGKILL of iris, at the next iris command. Each way ends every process of the instance and removes its folder.


## Sandbox copies of a remote profile

A remote profile file can be the base of a sandbox: a copy of the app running somewhere isolated and reached through a loopback-only forward. Sandboxes are declared in `~/.config/iris/sandboxes.json`, never in a profile:

```json
{
  "box1": {
    "base": "remote-demo",
    "port": 18443,
    "connect": "127.0.0.1",
    "ca_file": "/absolute/path/to/ca.pem",
    "spki": "<base64 of the SHA-256 of the certificate's public key info>"
  }
}
```

`remote-demo@box1` then means the base profile, reached at `connect:port` with the certificate pinned by `spki` and trusted through `ca_file`. `connect` defaults to `127.0.0.1` and must be a loopback literal, `port` must differ from the base profile's own port, and the base must be a remote profile (a local one is refused, because iris runs and stops a local app by pid). A run that names a sandbox goes nowhere else, and one that names a sandbox that is not declared is `refused:sandbox`.

## Profiles in results

- `iris profiles [--repo NAME] [--json]` lists each profile with its `source`, routes, readiness condition and whether it starts a server, is remote or logs in.
- `iris doctor` shows the profile directory, how many files loaded, any that widen the blackhole with `allow_hosts` (`widening`), any that share an origin (`collisions`), every file it refused with the reason (`invalid`), and every file that uses a power with its guard result (`powers`).
- Over MCP, `iris_profiles` (read-only) answers the same question as `iris profiles`.
