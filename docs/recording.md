# Recording

iris can film itself driving your app: a screenplay in, an mp4 and a JSON sidecar out. It is meant for demos, release clips and agent receipts.

A recording is never evidence. No verdict reads a film, none moves because one was taken, and everything derived from one (a cut, a GIF, a still) says `evidence: false` in its sidecar. The contact sheet from `--film` and a PNG from `--out` are how you verify. A film shows what happened when a camera was running.

iris authors no video encoder or muxer. Chrome encodes the film. A few post-production commands use an optional `ffmpeg`, found on `PATH` or via `IRIS_FFMPEG`, never installed and never required.

## A screenplay

A screenplay is a flow (the same document you save from a session, see [sessions.md](sessions.md#flows)) with optional keys that only a film reads. Replayed as a plain flow, it produces a plain verdict. [screenplay.md](screenplay.md) describes the document and every step kind.

```json
{
  "format": 3,
  "header": {
    "route": "/",
    "record": { "width": 1280, "height": 720, "fps": 30, "humanize": true, "cursor": "ring" }
  },
  "steps": [
    { "kind": "act", "verb": "click", "locator": { "role": "button", "name": "Save" },
      "caption": "Save the page", "dwell": 1.0 }
  ]
}
```

Save it as `~/.config/iris/flows/tour.json` (or under `$XDG_CONFIG_HOME/iris/flows`), then:

```sh
iris flow validate tour.json                                  # static check, no browser
iris record tour.json --url http://localhost:5173/ --rehearse # replay with no camera
iris record tour.json --url http://localhost:5173/ --out tour.mp4
```

`header.record` keys are `width`, `height` (16 to 7680 and 16 to 4320), `fps` (1 to 120), `humanize`, `cursor` (`arrow`, `dot`, `ring`, `none`), `seed`, `allow_all_hosts`, `allow_hosts`, `allow_internal_hosts`, `color_scheme`, `reduced_motion`, `bitrate`, `high_profile`, and `title`, `end_card` and `card_seconds` (0 to 30, default 2) for title and end cards. Step keys that only a film reads:

| Key | Effect |
| --- | --- |
| `caption` | Text drawn over the film, or `{"text": "...", "place": "top" \| "bottom" \| "auto"}`. Also a cue in the WebVTT file. |
| `dwell` | Seconds to hold after the step's effect (0 to 60). |
| `pace` | Multiplier on the cursor's glide speed (0.05 to 20). |
| `zoom` | `{"on": locator, "factor": 1 to 8, "seconds": 0 to 30}`: frame the control. |
| `still` | `true` or `{"scale": 1 to 3}`: also write one PNG of the page after the step. |
| `id`, `chapter` | A stable name and a chapter mark in the sidecar timeline. |
| `hidden` | A setup step `iris cut` may drop, only when it succeeded. |
| `ramp` | On a `pause` step: `iris cut` plays this span faster (2x by default, at most 4x), with a badge. |

### Rehearse first

`--rehearse` replays the screenplay against the live app with no camera. It dispatches: it clicks and types exactly as a real take does, so it changes your app's state and is neither a dry run nor instant. Each step reads `resolved`, `ambiguous`, `missing` (with `near`), `failed` or `not-attempted`, and the first step that is not resolved ends the run. The result is `rehearsed`, never `recorded`, and the exit is 0 only when every step resolved. Flags that name a file or a film property are refused beside it.

### What a take writes

With `--out tour.mp4`, a take writes these files (a relative `--out` lands in the [artifact root](cli.md#the-artifact-root)):

- `tour.mp4`, the film. With `--chunked` it is appended as the take runs, so a hard kill leaves a playable prefix. A chunked file carries no duration header; `iris media remux` fixes that (below).
- `tour.mp4.json`, the sidecar: the steps' ledger, the `timeline` (each step's film time, the control's role and name, the box the actionability gate measured, the cursor track and idle gaps), the `quality` the file really achieved, the host policy and a `clock` check.
- A `.vtt` file named for the film (`tour.vtt` beside `tour.mp4`) when captions were drawn, one cue per caption. A caption with no film time is listed in the file's first `NOTE`, never guessed.
- `tour.mp4.stills/` for steps with `still`, one PNG per step named `NN-<step id>.png`.
- The result reads `recorded` only when an mp4 was written and parses. `--out ""` or no `--out` runs the take and reads `unverified:no-file`.

`iris timeline validate [--film take.mp4] sidecar.json` checks a sidecar against its schema. [screenplay.md](screenplay.md#the-sidecar) describes what the sidecar holds.

Useful options: `--seed N` (every path in the take derives from one number), `--cursor`, `--bitrate`, `--high-profile` (H.264 High instead of Baseline), `--no-direction` (the raw take, with no caption, zoom or card), `--stop-on-fail` and `--repo` with a [profile](profiles.md). A recording lets the page reach every host by default, the opposite of `shoot`, because a reel of somebody's site with their logo blackholed is a false picture of it. `--no-allow-all-hosts` restores the blackhole.

### Variants

`--color-scheme light|dark` and `--reduced-motion` film the page under `prefers-color-scheme` and `prefers-reduced-motion: reduce`. A variant is a separate take, never a re-render. iris reads the preference back from the document and records `variant.read_back`: `true` means the browser reported it, not that the site has styles for it, so a site with no dark theme filmed in dark is a light film that still reads `true`.

### Typing is shielded

iris drops the frames while a credential is typed, and films a card in their place.

- A sign-in (`--repo` with a login) is filmed behind the shield from before the login page loads until the login flow ends, with a `signing in` card.
- A screenplay step that acts on a field iris reads as a credential field (a `type`, a `press`, a click into it) raises the shield before anything is sent to the field, with a `typing hidden` card. It stays up until the page loads a new document in a later step, and for a second after that, so a page that reveals the value in place is not filmed, and a back or forward navigation raises it again. A single-page app that never loads a new document stays on the card to the end of the take.
- Typing into any other field is filmed.

When the shield comes down after a screenplay step or a live call, iris starts the screencast again and keeps the card up until the first frame of the page as it is then has been drawn, so a page that loaded behind the card is in the film even if it never paints again. No frame taken while the shield was up is used. A take stopped right after the shield came down stays on that frame for a second before it ends; one stopped while the shield is still up ends on the card, and a live take with no frame from outside the shield has no film (`unverified:live-take-failed`, and its reason says so). The end of a sign-in asks for no frame, because the sign-in page may still be showing what was typed: the card comes down and the film shows the next thing the page paints.

What the shield does not cover:

- A new document that shows the password is filmed once the shield comes down: a welcome page that echoes it, a page that prints the `?p=` it was sent, or a page that prints the password of its own URL.
- A password field that already holds a value while no shield is up (filled by the page, or still on screen after a sign-in) is filmed as the page draws it. Unrevealed, that is one dot per character, so the film shows the password's length.
- A page that turns an ordinary field into a password field while iris is typing into it is shielded from the end of that step, so that step's typing is in the film.
- iris reads the field, not what you typed: a secret typed into a field it reads as ordinary is filmed.

A flow or screenplay step that would type a `{{user}}` or `{{pass}}` placeholder is refused. `flow save` leaves out, and names in `skipped`, a step that typed into a credential field, a step holding a password the session typed, a step holding a credential placeholder, a step whose value was meant for a field iris never read, and a step that answered a prompt with text. A dialog answer whose text reached no page (a dismissed prompt) is saved without the text, and the save's `reason` says so instead.

## Cutting a take

`iris cut` makes one derived film from one take (a path relative to the current directory, with its sidecar `<take>.json` beside it, or `--timeline` to name another), composed by a fresh headless Chrome with a crop that follows the take's timeline: the acted elements and the cursor track. The crop comes from DOM rects and cursor samples, never from pixels, and the output is the largest even-sided crop of the aspect that fits (never upscaled).

```sh
iris cut take.mp4 --aspect 9:16 --out social.mp4
iris cut take.mp4 --aspect 9:16 --out social.mp4 --cursor-style ring     # draw a cursor and click ripples
iris cut take.mp4 --aspect 16:9 --out fit.mp4 --zoom-fit                  # perform zooms the live take refused
iris cut take.mp4 --aspect 16:9 --out vo.mp4 --audio voice.wav            # mux your own audio file
iris cut take.mp4 --aspect 16:9 --out demo.gif --gif --gif-fps 10 --gif-width 480
iris cut take.mp4 --aspect 16:9 --out short.mp4 --trim-idle               # drop an agent's thinking time (live takes)
```

- The cut is real-time bound: its wall-clock is about the film's length. It is CLI only.
- It refuses by name and writes nothing for a take it cannot read (`refused:take`), a take whose SHA-256 does not match its sidecar (`refused:take-mismatch`), a take that was not `recorded`, a bad aspect, or an output that already exists (`refused:out-exists`). It never replaces a file.
- Title cards, end cards and the sign-in shield are shown whole, scaled inside the output with bars.
- A cut is a second lossy H.264 pass. The sidecar reports the quality it measured. A GIF is built by a vendored encoder in a network-blackholed scratch browser (5, 8, 10, 20, 25 or 50 fps, 240 to 800 px wide, at most 600 frames).
- `<out>.json` (for `social.mp4`, `social.mp4.json`) names `derived_from` (the take's name, hash and size), what was `removed`, and `evidence: false`.
- iris synthesises no speech. `--audio` muxes a file you supply (wav, mp3, ogg, flac, m4a or aac, at most 64 MiB), and `--audio-normalize` loudness-normalises it first with `ffmpeg`.

## Post-production with ffmpeg

```sh
iris media remux take.mp4 fixed.mp4    # copy a chunked take into a progressive mp4 with a real duration
iris doctor --media                    # WebCodecs, supported codecs, and ffmpeg by capability
```

`remux` copies samples without re-encoding. It needs an `ffmpeg` that can read and write mp4, found by capability and not by name. Without one the command refuses by name (`refused:ffmpeg-absent`, `refused:ffmpeg-incapable`) and writes nothing.

## Live takes over MCP

`iris_record_start` and `iris_record_stop` let an agent film its own drive of a live session. This is experimental and off: it works only when a human sets `IRIS_LIVE_RECORDING=1` in the server's environment. Both tools are always listed and answer `refused:live-recording-off` while it is unset.

- One take per session and one per server. The film is chunked, with a sidecar whose `source` is `live`.
- Every call that can put a character in a page is shielded from before it is dispatched until a second after it returns. After a credential field it stays up until the page loads a new document in a later call. The timers run only between calls, so an `iris_pause` holds the card until it returns. `show_typing: true` releases the shield only for plain search and comment boxes, under narrow rules, and never for anything that looks like a credential.
- Closing the session, an idle reap, stdin EOF or a signal ends a running take and finishes its film inside a bound.
- A stop answers `recorded`, `unverified:live-take-partial`, `unverified:live-take-failed` or `logged` (the camera could not start). `verdict` is always null.
- A film made this way can be cut with `iris cut ... --trim-idle`.
