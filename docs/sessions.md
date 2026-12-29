# Sessions: driving a live page

A session is a browser iris keeps open across calls, so an agent can look at a page, act on it and look again. This page covers the loop, the rules it follows, and the three opt-in features that reach outside the page.

## Desktop apps

A session can also hold a desktop app that iris launches from a profile file, with `iris_open {"repo": "NAME"}` or `iris session open --repo NAME`. What it takes, what it refuses and how it ends are under [holding an app open](profiles.md#holding-an-app-open).

## One process holds a session

A session cannot outlive the process that opened it. iris talks to Chrome over a pipe it owns (no debugging port), so when the opener exits the pipe closes and Chrome shuts itself down. There is no reattach.

That makes the two faces different:

- Over MCP the server is one long-lived process, so `iris_open` gives you a session that every later tool call drives. This is the mode agents use.
- Over the CLI each invocation is its own process. `iris session open --url URL` therefore probes: it opens a session, reports `probed`, and closes it, which answers "can iris open a session against this target". `--hold` stays in the foreground and holds the session until its TTL or Ctrl-C. A command that takes `--session` needs a session held by the same process, and no shell process holds one: from a shell, `act`, `check`, `wait`, `pause`, `snap`, `tabs`, `tab`, `upload`, `downloads` and `flow save` or `flow run` answer `refused:not-live-here` for a session another process holds (one from `session open --hold` in another terminal, or from an MCP server) and `no-such-session` for an id nobody recorded. `observe`, `look`, `measure` and `baseline` take `--url` or `--repo` instead and open their own browser for the one call. `session list` and `session close` work across processes.

Sessions have an idle TTL: 600 seconds for the CLI's `--hold` (`--ttl` changes it, 1 to 3600), 180 seconds for a session opened over MCP. Expired sessions are reaped, and a running tool call holds a lease that stops the reaper closing its session mid-call. `iris mcp` closes every session it holds when stdin ends or it receives SIGTERM.

A process holds at most `IRIS_SESSION_CAP` sessions (default 2). Past that, `iris_open` answers `refused:session-cap`, naming each open session. It never evicts one to make room.

## The loop

Over MCP (the tool names are in [mcp.md](mcp.md)):

```
iris_open     {"url": "http://localhost:5173/"}                       -> state "opened", session "s965979"
iris_observe  {"session": "s965979"}                                  -> the controls, each with a ref (e1, e2, ...)
iris_act      {"session": "s965979", "role": "button", "name": "Save", "verb": "click"}  -> "acted"
iris_check    {"session": "s965979", "check": "visible", "role": "button", "name": "Save"} -> "assert-ok"
iris_snap     {"session": "s965979", "out": "after.png"}              -> a picture of where the page is now
iris_close    {"session": "s965979"}
```

Every verb here also exists on the command line (`iris session open`, `iris observe`, `iris act`, `iris check`, `iris snap`, `iris session close`), with the limits of one process per session described above.

### Reading a page

`observe` reads the accessibility tree and lists the actionable controls (role, name, ref). Headings and landmarks are listed for context and carry no ref. Listing is capped by a character budget (`--budget`) and says when it truncated. A page with clickable elements that are not in the accessibility tree (a `div` with an `onclick` and no role) reads `observed-partial` and counts them, because "I listed everything" would be false. `act` can drive one by the selector and text that `observe` printed in its off-tree listing (`--offtree` and `--offtree-text`), and the result is `unverified:offtree`: iris cannot certify the control is reachable by keyboard or by a screen reader.

`look` draws a coordinate grid and a labelled box on every ref. `measure` reports positions and visibility in viewport pixels. `snap` photographs the session where it is, without navigating or moving anything. For one call at another size, `snap --width 390 --dpr 2` resizes, waits for the page to hold still, photographs and restores.

### Acting

`act` does one thing to one target. Name the target by ref (`--ref e3`, from the latest `observe`), or by what it is called with `--role button --name Save`, with no observe first.

- Verbs: `click`, `dblclick`, `hover`, `type`, `press`, `clear`, `select`, `check`, `scroll`, `contextmenu`, `wheel`, `drag` and `dialog`.
- A locator that matches nothing is `fail:locator` with `near`, up to five close candidates. It is a hint: nothing is retargeted. A locator that matches several controls is `unverified:ambiguous` and clicks nothing, unless you pass `--nth`.
- `--name-mode` loosens the name comparison (`normalised`, `prefix`, `pattern`), and `--role button,link` accepts any of up to five roles. A looser mode never turns an ambiguity into a quiet success on another node.
- `--steps` takes a JSON list of at most 20 steps, validated whole before anything runs, and stops at the first step that is not `acted`; the rest come back `not-attempted`.
- `press --hold SECONDS` holds a key down (with repeats, as a real held key does), and `click --hold` is a long press. The release is always sent. One that failed is `unverified:release-failed`, and the next input releases it first.
- `--effect` measures whether the page's pixels changed, beside `dom_changed`, which cannot see a hidden toggle or a canvas repaint.
- `--at X,Y` clicks a point. It names nothing, marks the session `unverified:pixel`, and iris never claims to have read the picture.

Every act answers with `refs_added` and `refs_removed` (what appeared and disappeared), and a stale ref after a navigation is `unverified:stale-ref`.

An act never types a credential placeholder (`{{user}}`, `{{pass}}`): one in any text you give it (the value, a prompt's `text`, a drag's `to`, a ref, role, name, `offtree` selector or text, or point) is `refused:credential-step`, before anything is typed or logged, over MCP and from the CLI alike. Other braces, such as `{{name}}`, are ordinary text. A typed value into a password field is never echoed in a reason, a step detail or a log.

### Asserting and waiting

`check` makes a claim and polls to a deadline, so it waits for the app instead of racing it. The vocabulary is closed: `visible`, `hidden`, `text`, `count`, `attr`, `url`, `console_clean`, `network_ok`, `not_blank` and `form_valid`. A failed claim is `fail:assert`. A check with nothing to assert (`text`, `count`, `attr` or `url` with no expectation) is `unverified:assert`, because every string contains the empty string.

`wait` makes no claim. `iris wait --session S --until visible --role button --name Approve --timeout 40` answers `waited`, or `unverified:wait-timeout` after the timeout (default 5, at most 120). A timeout is never a pass and never a fail. The `until` set is `visible`, `hidden`, `enabled`, `disabled`, `present`, `absent`, `url`, `url-prefix` and `network-idle`. A wait that succeeds changes nothing else; it never lifts `unverified:unsettled`.

### Dialogs

A page's `confirm` or `prompt` blocks every call to the page until it is answered, and iris never answers one itself. The session holds it pending. The act that raised it reports the open dialog, and every other verb answers `refused:dialog-open` until you answer with `act --verb dialog --value accept|dismiss` (with `--text` for a prompt, which iris never saves in a flow). An `alert` is dismissed and named on the step.

## Opt-in features that reach outside the page

Each is off by default, is chosen when the session opens, and cannot be switched on per call.

### Tabs

`--keep-tabs` (MCP `keep_tabs`) keeps popups the page opens as tabs, at most 8. `iris tabs` lists them, `iris tab switch ID` makes one the page every other verb drives (refs from the old tab go stale), and `iris tab close [ID]` closes one. Without the flag, a popup is reported on the act that opened it and closed. A `blob:` or other refused-scheme popup never becomes a tab. Not available with `--device` or `iris record`.

### Downloads

`--allow-downloads` saves the downloads a page starts, into the session's artifact directory, with a sanitised name, mode `0600`, a per-file cap (`--max-download-mb`, default 25) and at most 16 files. Nothing is ever opened or run. `iris downloads --session S` lists what was saved. Without the flag a download is refused and named, and no file is written.

### Uploads

`--allow-uploads DIR` turns `iris upload` on for files inside that one directory (an absolute path at least three levels deep, never `/`, `/tmp`, a home directory, a credential or a system location). The page is handed a private copy, never your file, and a file put in an input is read by the page, which may be remote, so iris cannot see where it goes. A path that names a known credential location (`.ssh`, `.aws`, `.gnupg` and similar) is refused, but that is a name list and defence in depth. The directory you pass is the real control, so keep secrets out of it. Over MCP the directory must lie inside a root a human listed in `IRIS_UPLOAD_ROOTS` in the server's environment, and it is the resolved directory the session keeps that must, so a link swapped in while the session opens is refused. `iris flow save` refuses an upload step.

## Flows

A flow is a replayable list of steps saved from a session. It stores locators (role and name), not refs, so it survives a redesign that renumbers controls.

```sh
iris flow validate checkout.json              # static check: no session, no browser (works from a shell)
```

Over MCP, `iris_flow` with `action: "save"` writes the steps a session took (`path: "checkout.json"`), and `action: "run"` replays a file into a live session. From a shell, `iris flow save` and `iris flow run` need a session the same process holds, so they answer `refused:not-live-here` (a session another process holds) or `no-such-session` (an id nobody recorded).

`save` writes format 3. A flow that uses a looser locator (a name mode or a role list) is format 4, and one with a held key or a long press is format 5. iris reads formats 1 to 5 and refuses any other.

A replay runs every step. A step that fails does not stop it: a later act still dispatches against the live app, and a flow that failed at step 3 and recovered by step 7 is a failed flow. The result's `verdict` and `failed_step` name the failure, and a wait that timed out is `unverified:wait-timeout`. Two replays do stop at the first step that did not work, because continuing would be wrong for them: a sign-in (a profile's `login`) must not go on to type a password after its username step missed the field, and a flow replayed by `verify --after` or a profile's `states` must reach its state or say it did not. A replay in a session opened without the device the flow was saved under reports the difference under `environment`.

Flows live in `$XDG_CONFIG_HOME/iris/flows` (`~/.config/iris/flows`) and are read from there by name. A flow that still carries a credential placeholder is refused before anything is dispatched. `flow save` leaves out, and names in `skipped`, a step that typed into a credential field, a step holding a password the session typed into one, a step whose value or expectation was meant for a field iris never read, a step holding a credential placeholder anywhere, and a step that answered a prompt with text. It never replaces a file that carries a placeholder in a step, which is a sign-in flow written by hand (`refused:out`): save under another name. A replay of a flow without its prompt step dismisses that prompt. A hand-written flow may carry the `text` itself.

## Sharing one server

An `iris mcp` process serves every subagent of one agent session, and nothing on the wire tells them apart. `iris_open` and `iris_close` take an optional `owner` tag (1 to 64 characters of `A-Za-z0-9_.-`). `close all` then closes only sessions carrying the same tag, and names the ones it left in `skipped`. The tag is a cooperation tag and is not authentication: a session id, `--everyone` and `iris down --sessions` close any session whatever its tag.

`iris session list` shows `holder`, `owner` and `mine` for each row. `all` means "mine" (the sessions this process opened, plus any whose holder process is gone), and a record with no holder at all is left alone.
