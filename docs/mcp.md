# MCP server

`iris mcp` serves the Model Context Protocol over stdio. It exposes 28 tools. Each calls the same code as its command-line verb, so a tool result has the same shape as `iris <verb> --json`.

## Set up

### Claude Code

```sh
claude mcp add --scope user iris -- "$HOME/.local/bin/iris" mcp
```

Use the absolute path of the `iris` binary you built. To let the tools run without a prompt, add `mcp__iris` to `permissions.allow` in your Claude Code settings. Tools that spawn a browser or write a file (`iris_shoot`, `iris_verify` and most others) will still ask in plan mode, and that is correct: only a tool that writes nothing and leaves no process behind carries `readOnlyHint`.

### Any other MCP client

Register a stdio server whose command is the `iris` binary and whose only argument is `mcp`. For clients that take a JSON config:

```json
{
  "mcpServers": {
    "iris": { "command": "/absolute/path/to/iris", "args": ["mcp"] }
  }
}
```

The server answers `initialize` with the client's protocol version when it is `2024-11-05`, `2025-03-26`, `2025-06-18` or `2025-11-25`, and with `2025-06-18` otherwise. It advertises tools only. Run `iris doctor` from the same environment first: the server reads the same configuration and finds the same browser.

### Environment the server reads

Some switches exist only in the environment of whoever launches the server, so an agent cannot flip them for itself.

| Variable | Effect |
| --- | --- |
| `IRIS_UPLOAD_ROOTS` | Directories `iris_open allow_uploads` may name. Without it, uploads are refused. |
| `IRIS_LIVE_RECORDING=1` | Lets `iris_record_start` film. Off otherwise. |
| `IRIS_ALLOW_SCHEMES` | Extra URL schemes (`file`, `view-source`). There is no tool parameter for this. |
| `IRIS_SESSION_CAP` | Held sessions per server (default 2). |
| `IRIS_BROWSER_SLOTS` | Browsers a one-shot call may start across the box. |
| `IRIS_MCP_MAX_CHARS` | Size at which a tool answer is replaced by a summary that says it was cut (default 40000). The summary keeps `verdict`, `state`, `reason`, `url` and `arm` at the top level. |

## What the tools do

The five tools marked "read-only" make no change and leave no process; each was measured to write nothing. Every other tool claims no `readOnlyHint`.

### Judge

| Tool | What it does |
| --- | --- |
| `iris_shoot` | Capture any URL and judge it. Takes the same options as `iris shoot` (`settle`, `device`, `widths`, `contrast`, `a11y`, `ready`, `allow_hosts` and more). |
| `iris_verify` | The full ritual against a route of a described app. |
| `iris_sweep` | Every route of a described app in one browser, plus the check that two routes should not produce the same picture. |
| `iris_prove` | Break a page on purpose and check that iris notices. |
| `iris_baseline` | Record or compare a visual baseline. A first compare is never a pass. |

### Sessions

| Tool | What it does |
| --- | --- |
| `iris_open` | Open a live session against a URL or a described app. Opt-ins: `keep_tabs`, `allow_downloads`, `allow_uploads`, `login`, `owner`. |
| `iris_observe` | List what can be acted on, with a ref for each. |
| `iris_act` | Do one verb to one target, or a list of up to 20 steps. Also answers a JavaScript dialog. |
| `iris_check` | Assert one thing, polled to a deadline. |
| `iris_wait` | Wait, bounded, for one condition. Makes no claim. |
| `iris_look` | A capture with a coordinate grid and a box on every ref, or what sits under a point. |
| `iris_measure` | Where things are and whether they render. A reading, no verdict. |
| `iris_snap` | Photograph the session where it is, optionally at another size for one call. |
| `iris_pause` | Record a beat in the session's log so a saved flow carries it. Dispatches nothing. |
| `iris_tabs` | List, switch or close tabs (needs `keep_tabs`). |
| `iris_upload` | Put files into an `<input type=file>` (needs `allow_uploads`). |
| `iris_flow` | Save a session's steps as a flow, or replay one. |
| `iris_close` | Close a session by id, or all of the server's sessions under one owner tag. |

### Record

| Tool | What it does |
| --- | --- |
| `iris_record` | Film a screenplay and write an mp4 plus a JSON sidecar. Mints no verdict. |
| `iris_record_start`, `iris_record_stop` | Film a live drive of a session. Off unless `IRIS_LIVE_RECORDING=1`. |

### Inspect and tidy

| Tool | What it does |
| --- | --- |
| `iris_doctor` (read-only) | What this machine can do: browser, slots, policies, artifact root, profiles. |
| `iris_ports` (read-only) | What is listening on a port. Use it to catch port drift, where a stale dev server keeps the default port and the new one lands one up. |
| `iris_profiles` (read-only) | Each profile's name, source, routes and readiness condition. |
| `iris_sessions` (read-only) | The sessions iris is holding, newest first. Never reaps. |
| `iris_flow_validate` (read-only) | Check a flow or screenplay file without a session or a browser. |
| `iris_serve`, `iris_down` | Start or stop a dev server a profile says how to run. |

## CLI only

These commands have no tool: `iris cut` and `iris media remux` (a minutes-long pass is a poor fit for a tool call), `iris learn`, `iris downloads`, `iris browser install`, `iris checks`, `iris graduation` and `iris timeline`.

## Behaviour to rely on

- Every tool result that carries a verdict or a state also carries `arm`, the exact word that fired (see [verdicts.md](verdicts.md)). `null` means nothing fired. Read `arm`, not `reason`.
- Numeric inputs are checked, and an out-of-range value is handled one of two ways. Some are refused by name (`dpr` outside 1 to 4, a viewport width nobody uses). Some are clamped to the nearest limit, and the `reason` says so (`repeat` at 50, `ttl`, `max_download_mb`, `film_seconds`, the seconds of a pause). `settle` (at 60, and 30 for `iris_measure`) and a `ready` timeout (at 30) are clamped without a word, and a negative `settle` becomes 0, which means do not watch: the values iris used are in `settled` and `watched` and in `ready.timeout_s`. The server forwards these numbers as given and does not enforce the minimum and maximum in the tool schema. A non-finite number cannot arrive as JSON, so that case is a command-line one (see [cli.md](cli.md)).
- Enumerated inputs (`verb`, `check`, `cursor`) are real `enum`s in the tool schema.
- A relative `out` lands in iris's artifact root. `outside_root: true` allows a path elsewhere, with the limits in [cli.md](cli.md#the-artifact-root).
- Sessions are held by the server process. When the client closes stdin or the server receives SIGTERM, every session it holds is closed.
- Subagents of one agent session share one server. Pass the same `owner` tag to `iris_open` and `iris_close` to keep `close all` from taking a sibling's sessions. See [sessions.md](sessions.md#sharing-one-server).
