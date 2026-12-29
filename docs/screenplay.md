# Flows, screenplays and the sidecar

This page describes the two JSON documents you write or read around `iris record`: the flow (which a screenplay is) and the sidecar a take leaves behind. For the commands that use them see [sessions.md](sessions.md#flows) and [recording.md](recording.md).

## The flow document

A flow is a JSON file in `$XDG_CONFIG_HOME/iris/flows` (`~/.config/iris/flows`), addressed by name (`tour.json`). A session saves one, and you can write one by hand. A screenplay is a flow with extra keys that only a film reads, so every screenplay also replays as a plain flow and gives a plain verdict.

```json
{
  "format": 3,
  "header": {
    "route": "/",
    "record": { "width": 1280, "height": 720, "fps": 30, "cursor": "dot" }
  },
  "steps": [
    { "kind": "wait", "until": "visible", "locator": { "role": "button", "name": "Save" }, "timeout": 5, "hidden": true },
    { "kind": "act", "verb": "hover", "locator": { "role": "button", "name": "Save" },
      "id": "hover-save", "chapter": "Controls", "caption": "Hover the button",
      "zoom": { "on": { "role": "button", "name": "Save" }, "factor": 2, "seconds": 0.6 } },
    { "kind": "pause", "seconds": 1.5, "ramp": { "speed": 3 } },
    { "kind": "navigate", "url": "/about.html", "timeout": 10, "caption": "On to the about page" },
    { "kind": "check", "check": "text", "expected": "About page text." }
  ]
}
```

| Key | Meaning |
| --- | --- |
| `format` | The format number, 1 to 5. Saving writes 3. A step with a name mode or a role list needs 4, and a step with a `hold` needs 5, and a document that says a lower number than its steps need is refused. |
| `header` | Where the flow came from. A saved flow records `iris_version`, `browser_build`, `profile`, `route`, `viewport`, `dpr`, `network_policy`, `swiftshader` and `device`, and a replay reports any difference under `environment`. A hand-written screenplay may carry just `route` (where the film starts, unless `--url` says otherwise) and `record` (below). |
| `steps` | The list of steps. |
| `skipped` | What a session did that a flow cannot carry (a baseline check, an upload), so a replay is never quietly shorter than the session. |

A flow may be at most 16 MiB. `iris flow validate NAME` reads it without a browser and says `valid` or lists `problems`.

### Step kinds

| `kind` | Keys | What it does |
| --- | --- | --- |
| `act` | `verb`, `locator`, `value`, `fast`, `to`, `at`, `cadence`, `hold` | One action on one target. Verbs: `click`, `dblclick`, `hover`, `type`, `press`, `clear`, `select`, `check`, `scroll`, `contextmenu`, `wheel`, `drag`. `value` is the text, key, option or wheel delta. `to` is a drag destination, `at` a point (`x,y`), `cadence` seconds between typed characters, `hold` seconds a `press` or `click` is held. |
| `check` | `check`, `locator`, `expected` | An assertion: `visible`, `hidden`, `text`, `count`, `attr`, `url`, `console_clean`, `network_ok`, `not_blank` or `form_valid`. |
| `pause` | `seconds` | Hold for 0 to 60 seconds (default 1). A document's pauses add up to at most 300 seconds. |
| `dialog` | `answer`, `text` | Answer a JavaScript dialog: `accept` or `dismiss`, with `text` for a prompt (written by hand: `flow save` never writes it). |
| `wait` | `until`, `locator` or `text` or `url`, `idle_ms`, `timeout` | Wait for a condition. `until` is `visible`, `hidden`, `enabled`, `disabled`, `present`, `absent`, `url`, `url-prefix` or `network-idle`. `idle_ms` is 50 to 5000 (default 500). `timeout` is 0 to 120 seconds (default 5) and belongs to this step alone. |
| `navigate` | `url`, `timeout` | Go to a URL (a relative one resolves against the current page). `timeout` is 0 to 120 seconds (default 30). It goes through the same scheme and host policy as a command-line target. |

A locator is `{"role": "button", "name": "Save"}` with an optional `"nth"`. A looser comparison adds `"name_mode"` (`normalised`, `prefix` or `pattern`) or lists up to five roles, which makes the flow format 4. A step that names a control that is not there reads `fail:locator`, and one that matches several reads `unverified:ambiguous`.

`{{user}}` and `{{pass}}` are credential placeholders, filled from `credentials.json` by a profile's login (see [profiles.md](profiles.md#sign-in)). A flow that still carries one anywhere else is refused before anything is dispatched, and a caption, title or card that carries any `{{...}}` is refused too, because it would print on the film.

## Screenplay keys

Everything below is optional, lives in keys a plain replay never reads, and is ignored when you replay the document as a flow.

### `header.record`

| Key | Meaning |
| --- | --- |
| `width`, `height` | Frame size, 16 to 7680 by 16 to 4320. |
| `fps` | Frames per second asked of the recorder, 1 to 120. |
| `humanize` | Move the cursor along a human-looking path. |
| `cursor` | `arrow`, `dot`, `ring` or `none`. |
| `seed` | One number every path in the take derives from. |
| `allow_all_hosts`, `allow_hosts`, `allow_internal_hosts` | The host policy for the take. A recording defaults to no blackhole; see [recording.md](recording.md). |
| `color_scheme`, `reduced_motion` | Film under `prefers-color-scheme` (`light` or `dark`) or `prefers-reduced-motion: reduce`. |
| `bitrate`, `high_profile` | Encoder requests. The sidecar's `quality` says what the file really got. |
| `title`, `end_card`, `card_seconds` | Full-frame cards before the first navigation and after the last step, each held `card_seconds` (0 to 30, default 2). |

### Step keys

| Key | Meaning |
| --- | --- |
| `caption` | Text drawn over the film, or `{"text": "...", "place": "top" \| "bottom" \| "auto"}`. Also a cue in the `.vtt` file. `place` is where `iris cut` draws it; `auto` picks the side away from the step's target. |
| `dwell` | Seconds to hold after the step's effect, 0 to 60. |
| `pace` | Multiplier on the cursor's glide speed, 0.05 to 20. |
| `zoom` | `{"on": locator or "changed", "factor": 1 to 8, "seconds": 0 to 30}`. Frames a control or the region that changed. A target that appears only after the step's first reading is refused for the film and never changes a verdict. |
| `id` | A stable name for the step in the sidecar: 1 to 64 characters of letters, digits, `_ . : -`, starting with a letter or digit, unique in the document. `step-<n>` is reserved for positions. |
| `chapter` | A label, at most 80 characters, listed as a chapter mark at the step's start. |
| `rect_of` | `{name: locator}` or `{name: {"text": "...", "nth": 0}}`, 1 to 8 names. The rects are read once after the dwell and listed under the step's `regions`. A text target is 1 to 200 characters. |
| `mark` | Like `rect_of`, with an optional `"track": seconds` (0.1 to 10). Records when the target first shows inside the step, listed under `timeline.marks`. At most 8 a step and 64 a screenplay. |
| `still` | `true` or `{"scale": 1 to 3}` (`true` is 2). Also writes one PNG of the page after the step, at that multiple of the window. At most 64 a screenplay. |
| `hidden` | `true` marks a setup step. The take films it whole, and `iris cut` drops it only when it succeeded. |
| `ramp` | On a `pause` step only: `true` or `{"speed": N}` (above 1, at most 4; `true` is 2). `iris cut` plays that span faster, with a badge. |

`rect_of`, `mark` and `still` are refused on a step that types a credential placeholder. `iris flow validate` reports every key that is out of range or in the wrong place before a browser opens.

## The sidecar

A take writes `<film>.json` beside the film (`tour.mp4` and `tour.mp4.json`). It is a log of what happened while a camera ran, never evidence. A cut or a GIF writes its own sidecar with `evidence: false` and a `derived_from` that names the take it came from.

| Top-level key | Holds |
| --- | --- |
| `iris_version`, `screenplay`, `recorded_at_unix` | What produced the take, from which file, and when. |
| `clock` | The three clocks a time can be read on (film time, the host's monotonic clock, the wall clock), each with its basis and origin. |
| `timeline` | The step-by-step account used for cutting (below). |
| `steps` | The step ledger: each step's `n`, `kind`, `verb`, `state`, `reason`, locator, dwell and pace. |
| `take` | The settings the take ran with: size, fps, seed, cursor, chunked, host policy, bitrate, `verdict` and `film_state`. |
| `film`, `file`, `container` | Frame counts and gaps, what the recorder and file writer did, and what the finished mp4 contains (brand, codec, profile, duration, sample counts). |
| `quality` | The profile, bitrate and level the file really achieved, as against what was asked. |
| `direction` | What the film drew: captions, cards and zooms performed or refused. |
| `vtt`, `stills` | The caption file and the stills directory, each with its count and `derived_from`. |
| `variant` | For `--color-scheme` and `--reduced-motion`, whether the browser read the preference back. |
| `environment`, `blackhole`, `why_blackhole`, `allow_hosts`, `allow_host_sources`, `allow_hosts_policy`, `resolver_rule`, `isolation` | The header and host policy the take ran under. |
| `pointer`, `chrome_clock` | Diagnostics: how many cursor moves were pushed and drawn, and samples of the host clock against Chrome's frame timestamps. |

### The timeline

Every time in the timeline is seconds of film, on the compositor's clock, where 0 is when the recorder started.

| Key | Holds |
| --- | --- |
| `version` | The schema version (1). |
| `clock`, `frame`, `film` | The clock's basis and a span check against the container, the frame size, and the film's duration, MIME type, SHA-256 and size. |
| `steps` | One row per step: `n`, `id` and `id_source` (`author` or `position`), `kind`, `verb`, `state`, `ran`, `start`, `end`, `hidden`, `t_action` and `t_acted` (when the action was dispatched and when it took effect), `motion` (frames relayed and decoded), `target` (the acted control's rect, as fractions of the frame and in CSS pixels), `regions`, `caption`, `zoom`, `still` and `still_reason`. A `pause` with a `ramp` also carries it. |
| `chapters` | `{n, id, t, label}` for each `chapter`. |
| `cursor` | The cursor track: `samples` as `[t, x, y]`, and `clicks` with the point and window of each click. |
| `marks` | One row per `mark`: `seen`, `t_first_visible`, `t_last_absent` and the rect. |
| `film_gaps` | Stretches longer than `film_gaps_threshold_s` (1 second) with no new frame, each with a `why` such as `card` or `no-frames`. A viewer sees them as a freeze. |

A step that did not run reads `ran: false` with a state such as `unverified:take-deadline` or `unverified:unknown-step`. A live take over MCP writes the same schema with `source: "live"` and, to keep the file free of anything typed, no step values.

`iris timeline validate [--film take.mp4] sidecar.json` checks the timeline against this schema without a browser, and with `--film` also rehashes the film against the sidecar. It lists the problems it finds, or says the timeline holds the schema.
