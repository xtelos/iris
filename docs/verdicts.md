# Verdicts

Every judging command (`iris shoot`, `iris verify`, `iris sweep`, `iris prove`) answers with a verdict. The vocabulary is small on purpose: "I could not look" has its own words and never shares one with "looks fine".

| Family | Meaning | Exit code |
| --- | --- | --- |
| `pass` | iris looked and nothing fired | 0 |
| `fail:<why>` | iris looked and saw a problem | non-zero |
| `unverified` (arm `unverified:<why>`) | iris could not look, or could not look all the way | non-zero |
| `unreachable` | nothing answered on the port | non-zero |
| `unverifiable:hover` | a hover-only reveal this browser cannot trigger | non-zero |

The result also carries `reason` (a sentence), `arm` (the exact word that fired, or `null` for a pass) and the evidence behind it. For `fail:<why>`, `unreachable` and `unverifiable:hover` the `verdict` field and `arm` are the same word. For an unverified result the `verdict` field is `unverified` and the why is in `arm` (`unverified:unsettled`, `unverified:not-ready`, and so on), so a script that matches on a why reads `arm`. Read `arm`, not `reason`, when a script needs to branch.

## What `pass` means

`pass` means "rendered, console clean, and every enabled check clean". iris does not know what your page is supposed to look like, so a broken layout that still renders earns a `pass` as easily as a good one. Two ways a pass can be hollow: a loading skeleton is not blank and throws nothing, and a route with no canvas passes a canvas bounce.

When the answer matters, pass `--out` and open the PNG. iris makes looking cheap and catches what looking cannot (console errors, a canvas that dies on remount, a dead server). It does not have opinions about design.

A pass says, in its `reason`, most of what it did not examine. It names a sweep that hit its cap (hit-testing stops at 400 controls, contrast at 600 text nodes), an unread frame that covers less than a quarter of the viewport, and hover selectors it checked on a sample and not on every target. An unread scope that is big enough to matter makes the result `unverified:unread` instead: a frame that covers a quarter or more of the viewport, or a page whose only content sits in frames or in closed shadow roots iris could not read.

Two limits are not covered by that promise. First, iris cannot see inside a closed shadow root: contrast, overflow, offscreen, images and occlusion skip them. A pass mentions a closed root only when the page's own content came from closed roots. A page with content of its own and a closed web component beside it passes with "rendered, console clean" and no word about the component. Second, if iris could not take the frame survey at all, it cannot tell whether an unread frame dominates the viewport. The result is then not `unverified:unread`, and the pass says "iris could not survey the page's frames" in its `reason`. Silence otherwise means iris looked and found nothing in what it could reach.

## Which verdict wins

When several things are wrong at once, iris reports the first row of this table that fired, and only that row. The table is an order, not a ranking by severity. A row that says iris could not look can sit above a row that reports a failure, so an `unverified` result can hide a failure further down. For example `unverified:network` (row 15, the event buffer overflowed) is returned before `fail:console` (row 16) even when console errors were read, and `unverified:unsettled` (row 17) before `fail:invisible` (row 18). In the network case the `reason` names the console errors iris did read, as a floor and not a total. Treat an `unverified` result as "iris could not say", never as "nothing was wrong", and branch on `arm`.

Where the order follows a rule, it is one of these: evidence iris already holds (the status code, whether a document arrived) outranks readings that need a render; an arm saying iris did not look at the page it was asked about (no document, another origin, a sign-in or an `--after` state that was never reached, a readiness condition that was not met) sits above the arms that read the capture; and for `invisible`, `overflow`, `occluded` and `unlabeled`, the `fail` fires when iris was asked to settle and watched the page hold still, and the `unverified` twin fires when it was not asked. `fail:network` and `unverified:network` are not that kind of pair: `unverified:network` fires on dropped events whatever the settle.

| # | Verdict | When it fires |
| --- | --- | --- |
| 1 | `unreachable` | Nothing listens on the port. |
| 2 | `fail:status` | The server answered with an HTTP error, not the intended page. |
| 3 | `unverified:no-document` | The navigation produced no document (a download, a 204, a scheme handed to another application). |
| 4 | `unverified:elsewhere` | The page ended on a different origin than the one asked for. |
| 5 | `unverified:moved` | Same origin, different path. Only with `--stay`, because healthy sites redirect. |
| 6 | `unverified:login` | A declared sign-in did not complete. |
| 7 | `fail:network` | The page's own requests failed. |
| 8 | `unverified:after` | The state asked for with `--after` was never reached. |
| 9 | `unverified:dialog` | The page raised an `alert`, `confirm` or `prompt` and iris answered it. iris never accepts one on a page's behalf. |
| 10 | `unverified:not-ready` | A declared readiness condition (`--ready-role`, `--ready-text`) was not met in time. The PNG is still written. |
| 11 | `unverified:no-capture` | There was nothing to look at. |
| 12 | `fail:remount` | The page was fine on first load and broke on remount (with `--bounce`). |
| 13 | `unverified:no-console` | Console collection never ran, so "nothing threw" cannot be said. |
| 14 | `fail:blank` | The page or canvas is empty. |
| 15 | `unverified:network` | The browser's event buffer overflowed, so iris cannot say the network or console were clean. |
| 16 | `fail:console` | The page threw within the collection window. |
| 17 | `unverified:unsettled` | iris was asked to watch the page settle and it never did. |
| 18 | `fail:invisible` | The DOM has content, the page settled, and nothing is painted. |
| 19 | `unverified:invisible` | Nothing is painted and no settle was asked for. |
| 20 | `fail:images` | An `<img>` finished loading and decoded to nothing. |
| 21 | `fail:overflow` | The document is wider than the viewport. |
| 22 | `unverified:overflow` | The same finding without a settle: iris cannot tell a broken layout from one still mounting. |
| 23 | `fail:occluded` | A control is covered at every probed point. |
| 24 | `unverified:occluded` | The same finding without a settle. |
| 25 | `fail:unlabeled` | A button, link, field or informative image has no accessible name (`--a11y`). |
| 26 | `unverified:unlabeled` | The same finding without a settle. |
| 27 | `fail:contrast` | Text is below WCAG 2.2 SC 1.4.3 contrast (`--contrast`). |
| 28 | `unverified:unread` | Content sits in a scope iris could not read, such as a cross-origin frame that covers a quarter or more of the viewport, or a closed shadow root that held the page's content and could not be read. |
| 29 | `unverified:unmeasured` | A check you switched on measured nothing. |
| 30 | `unverified:no-baseline` | The page was bounced, and the first mount was never vouched for. |
| 31 | `unverifiable:hover` | Rendered and clean, but some content is reachable only by a hover iris cannot trigger. |
| 32 | `pass` | Nothing above fired. |

Commands that are not verdicts use states of their own, with the same discipline. A request iris declines before starting anything is `refused:<why>` (for example `refused:scheme` for a URL that is not http or https, or `refused:busy` when every browser slot is taken). The verdict word of a refused judging command is still `unverified`, and `arm` carries the refusal. A wait that runs out is `unverified:wait-timeout`, never a pass and never a fail. A locator that matches nothing is `fail:locator` with a `near` list of close candidates, and one that matches several is `unverified:ambiguous`. See [sessions.md](sessions.md).

## The checks that read the page

Five verdicts come from reading the page rather than from a failed request or a thrown error.

| Check | Fires when | Needs | Cannot see |
| --- | --- | --- | --- |
| `fail:overflow` | The document is wider than the viewport, so part of it is reachable only sideways. | `--settle` | Content clipped inside an inner scroller, overflow at a width you did not ask for (use `--widths`). |
| `fail:occluded` | A control is covered at every probed point and every scroll position. | `--settle` | Covers that appear on hover or focus, controls below the fold, controls covered only in part. |
| `fail:images` | An `<img>` finished loading and decoded to nothing. | Nothing | A missing `alt` (that is `fail:unlabeled`), CSS background images, another host's broken image. |
| `fail:unlabeled` | A control or informative image has no accessible name. | `--a11y` and `--settle` | A name that exists but is useless, controls in an unread frame. |
| `fail:contrast` | Text is below 4.5:1 (3:1 for large text) against what is painted behind it. | `--contrast` | Text over a gradient or photo (reported unmeasured, never guessed), text under a translucent ancestor, non-text contrast. |

Contrast and accessibility are off by default because real apps have genuine findings on both, and switching them on would redden every route for a design decision made long ago. Their readings appear in the result either way, so look before you turn them on.

Same-origin frames are read, and a finding inside one names the frame. A frame iris cannot read (cross-origin, sandboxed) is named in the result, and one that covers a quarter or more of the viewport turns a `pass` into `unverified:unread`.

Beside these, three readings never move a verdict: `clipping` (how many controls an ancestor cuts off), the opt-in `keyboard` walk (`--keyboard`: which controls Tab cannot reach), and the `frames` survey.

### Proof for each check

A check may not report `fail` without evidence that it works. Each ships with a planted defect page that must fail and a twin without the defect that must pass. If the fixture is missing, the `fail` is rewritten to `unverified`.

```sh
iris checks             # run all five against their planted pages; exit 0 only if every one is proven
iris checks overflow    # one check
iris checks --list      # the registry as data, no browser
```

A proof has three outcomes: `proven`, `not-proven` (a fixture got the wrong verdict) and `blind` (iris could not look). `proven` says the check works. It says nothing about your app.

### When a check may block

A check must be right on 20 distinct unseen pages in a row before it may block a verdict, and at least 10 of those must be clean pages and at least 3 pages with the defect. Until then its `fail:` is an advisory: it appears in the `reason` and in an `advisories` list, and the verdict ignores it. The five shipped checks were already blocking before the rule existed and are marked grandfathered. A new check starts as an advisory.

```sh
iris graduation status    # each check: graduated, grandfathered or advisory
```

## Settle windows

By default iris captures 300 ms after `readyState` is complete. A longer default would be a guess dressed as rigour, so it stays short.

`--settle SECONDS` (on `shoot`, `verify`, `sweep`, and a profile's `settle` field) watches the page until it holds still and until visible content stops arriving. The result carries `settled` (true, false, or null when nobody asked) and `watched`.

- A page that never holds still, or whose content is still arriving when the budget ends, is `unverified:unsettled`.
- A page that never changes at all is also `unverified:unsettled`: iris cannot tell a finished page from one stuck on a loading state. Use `--settle` for apps that mount after load, and leave it off for static pages.
- Budget at least twice the app's worst mount time. The stability window is a quarter of the budget, so a run costs about the mount time plus half the budget.
- `--recurrence` additionally films the page and refuses a settle when it comes back to a frame it already showed, which is how a spinner stops satisfying a settle window. It is off by default because a healthy page with a looping decoration looks the same.

## Viewport widths and devices

`--window 390x844` sets a size and nothing else: the user agent stays desktop, touch is off, and a site that serves its mobile theme from the user agent still renders the desktop one into a narrow picture. For a phone, use `--device NAME`.

`--device` takes `iphone-se`, `iphone-15`, `pixel-8` or `ipad-mini` and applies the size, pixel ratio, user agent, touch and mobile viewport before the first navigation, then reads them back from the page. A device the browser did not take is `unverified:device` and nothing is captured. `--device` cannot be combined with `--window`, `--widths` or a `--dpr` other than 1, and the attempt is refused as `refused:device`. A phone has no mouse, so a plain `:hover` reveal is not visited under a device.

`--widths 390,768,1440` runs the whole check at each width and reports the worst verdict with a per-width breakdown. The worst wins, for the same reason as `--repeat`: reporting the best would make a pass proportional to how many widths happen to be fine.

`--repeat N` runs the verdict N times and reports the worst, with the distribution. A pass that happens 7 times in 10 is not a pass.

## What `unverifiable:hover` means

iris launches the browser asking for no hover and no pointer, so it reports `(hover: none)` and a rule inside `@media (hover: hover)` never matches. iris fires `unverifiable:hover` only when an element is invisible at rest and its only way to become visible is such a rule: a `display:none` dropdown, an `opacity:0` tooltip. A cosmetic `hover:bg-blue-600` on a visible button never fires it.

A plain `:hover` rule (not wrapped in that media query) is checked with a real mouse move. What stays unverifiable is a rule inside the media query, a reveal iris could not aim at, a `::before` tooltip and a `:hover` inside `:has()`.

A browser that reports `(hover: hover)` anyway is not read for hover at all: the scan stops before it opens a stylesheet and no mouse is moved. Chrome for Testing 161 does this when it is launched without the request above. It can still happen if you point `IRIS_CHROME` at a wrapper that changes the browser's settings, or at a Chrome build that ignores `--blink-settings`. That run is `unverifiable:hover` for every page, a clean one included, and its reason says hover was not examined. It is never a pass.

The verdict says iris did not look at that content, and iris will not call an unobserved thing fine. The hover UI may be perfectly good: check it by keyboard focus or by review. The scan reads every stylesheet it can; a cross-origin stylesheet cannot be read, and the result reports `sheets_unreadable` when that happened.

## Limits worth knowing

- `fail:console` only sees errors thrown inside the collection window after load (about 300 ms by default). A throw that fires later is invisible to it.
- A sign-in card with no declared login reads `pass`: iris cannot tell it is a wall, and a card is not a defect. "A login wall is never a pass" holds only when the login is declared.
- A target must be `http` or `https` (or `data:` / `about:blank`). Anything else is `refused:scheme`. `file:` and `view-source:` can be allowed with `--allow-scheme` on the command line or `IRIS_ALLOW_SCHEMES` in the environment of whoever launched iris, and there is no MCP parameter for it, so an agent cannot unlock a scheme for itself. `javascript:` is never allowed.
- Any http(s) host is reachable, loopback and internal services included, because pointing iris at a local dev server is the everyday use. There is no host allowlist. `iris doctor` states this policy under `target_policy`.
