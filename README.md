# iris

iris is a visual-verification tool for AI coding agents. It opens your running app in a pinned headless Chrome, looks at it, and returns a verdict: `pass`, `fail:<why>` or `unverified:<why>`. It ships as one Rust binary with a command line and an MCP server, and it never uses a debugging port.

## Why

An agent that says "I checked the page" has often checked less than it claims: a screenshot of a stale dev server, a console nobody read, a page caught mid-load. iris is built so that "I could not look" can never read as "it looks fine". When it cannot see enough of the page to decide, the verdict is `unverified`, and `unverified` is never a pass. A `pass` names most of what it only partly examined, such as a small unread frame or a sampled hover check, but it cannot see inside a closed shadow root and does not always say so ([docs/verdicts.md](docs/verdicts.md#what-pass-means) has the limits).

## Install

iris builds from source with Rust. The repo pins the toolchain in `rust/rust-toolchain.toml`, and rustup picks it up for cargo commands run from inside `rust/`, so build from there.

```sh
git clone https://github.com/xtelos/iris iris && cd iris
(cd rust && cargo build --release --locked)
ln -sf "$PWD/rust/target/release/iris" ~/.local/bin/iris
iris browser install   # downloads the pinned chrome-headless-shell and checks it against a SHA-256 built into iris
iris doctor            # reports what this machine can do
```

`ffmpeg` is optional. iris detects it, never installs it, and only a few post-production commands use it.

## Quick start

1. Start your app on any local port (the examples use a Vite app on 5173).
2. Look at it from the command line:

   ```sh
   iris shoot http://localhost:5173/ --out page.png
   ```

   ```
   verdict          pass
   reason           rendered, console clean
   ...
   out              <artifact root>/page.png
   ```

   The real output has one `key  value` line for every reading iris took. These are the three to look at first.

   A `pass` means iris found nothing wrong. It cannot tell you the page is correct, so open the PNG when the answer matters.
3. Give the same tools to your agent over MCP. For Claude Code:

   ```sh
   claude mcp add --scope user iris -- "$HOME/.local/bin/iris" mcp
   ```

   Then ask it to open the app, click through a change and check the result. [docs/mcp.md](docs/mcp.md) covers other clients and permissions.

## Verdicts

| Verdict | Meaning |
| --- | --- |
| `pass` | iris looked and found nothing wrong: the page rendered, the console stayed clean and every enabled check came back clean. |
| `fail:<why>` | iris looked and saw a problem, for example `fail:blank`, `fail:console`, `fail:overflow` or `fail:contrast`. |
| `unverified` | iris could not look, or could not look all the way: the page never settled, a frame was unreadable, a dialog needed an answer. The `arm` field says why, as `unverified:<why>`. Never a pass. |
| `unreachable` | Nothing is listening on that port. iris says so within a few seconds instead of hanging. |
| `unverifiable:hover` | Content only a hover can reveal, which this browser cannot trigger. Never a pass. |

Any verdict other than `pass` exits non-zero, so a script can gate on it. Every command except `mcp`, `checks` and `timeline` takes `--json`. The full list and the order in which verdicts win is in [docs/verdicts.md](docs/verdicts.md).

## What it can do

- Judge a page: `iris shoot` for any URL, `iris verify` and `iris sweep` for the routes of an app you described in a profile. Options cover viewport widths, phone and tablet emulation, settle windows, contrast and accessibility checks. See [docs/cli.md](docs/cli.md) and [docs/profiles.md](docs/profiles.md).
- Drive a live page: open a session, read what can be acted on, click, type, wait and assert, then look again. See [docs/sessions.md](docs/sessions.md).
- Serve agents: 28 MCP tools wrap the same code as the command line. See [docs/mcp.md](docs/mcp.md).
- Record: film a scripted drive of an app as an mp4 with a JSON sidecar, then cut it to 16:9, 9:16 or 1:1, or to a GIF. A recording is never evidence. See [docs/recording.md](docs/recording.md) and [docs/screenplay.md](docs/screenplay.md).
- Prove itself: `iris prove` breaks a page on purpose and checks that iris notices, and `iris checks` runs each check against a planted defect.
- Read the design: [docs/how-it-works.md](docs/how-it-works.md) covers the design rules, and [docs/development.md](docs/development.md) covers building and testing.

## Platform support

Linux on x86_64 (WSL2 included) is the platform iris is built and tested on. macOS and Windows are not supported yet. On Linux arm64 there is no `iris browser install`, because Chrome for Testing publishes no headless shell for it; set `IRIS_CHROME` to a `chrome-headless-shell` you provide.

## Licence

iris is licensed under either of

- the Apache License, Version 2.0 ([`LICENSE-APACHE`](LICENSE-APACHE) or <http://www.apache.org/licenses/LICENSE-2.0>)
- the MIT licence ([`LICENSE-MIT`](LICENSE-MIT) or <http://opensource.org/licenses/MIT>)

at your option. The SPDX licence expression is `MIT OR Apache-2.0`. Copyright (c) 2026 Dylan Fodor.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in iris by you, as
defined in the Apache-2.0 licence, shall be dual licensed as above, without any additional terms or conditions.

The third-party files in the tree keep their own licences (see "Third-party code" below).

## Third-party code

iris is a Rust program. Three third-party works ship in this repository as files: vendored JavaScript for `iris cut --gif`, compiled into the binary and kept as source under `rust/crates/iris-js/assets/gifenc/`, the Chrome DevTools Protocol description that `iris-cdp`'s generated types come from, and one font kept as test data:

| file | version | licence | what for |
|---|---|---|---|
| `rust/crates/iris-js/assets/gifenc/gifenc.js` | gifenc 1.0.3 (tag `v1.0.3`, commit `15e2c3e6`, 22,617 bytes, sha256 `ab1ff6a0...0fdb59`) | **MIT AND MPL-2.0** | the GIF encoder behind `--gif` |
| `rust/crates/iris-cdp/protocol/browser_protocol.json`, `rust/crates/iris-cdp/protocol/js_protocol.json` | ChromeDevTools/devtools-protocol, commit `5b82e414` (roll r1654583, for Chrome 151.0.7922.34), pinned by `rust/crates/iris-cdp/protocol/PIN.json` | **BSD-3-Clause** (Copyright 2014 The Chromium Authors; `rust/crates/iris-cdp/protocol/LICENSE`, verbatim) | the protocol `iris-cdp-gen` reads to write `rust/crates/iris-cdp/src/generated.rs`, which is derived from it |
| `conformance/fixtures/served/bodies/39c29931201f08dd89fdba4129c76288e6baeecf7c94fe4f6a757f2b50718b1b.body` | DejaVu Sans Mono, version 2.37 | **Bitstream Vera Fonts licence**; DejaVu changes are in the public domain | a web font served by one recorded test page; test data only, not part of the binary |

The font is DejaVu Sans Mono from the DejaVu fonts team (http://dejavu.sourceforge.net). Its name table reads "Copyright (c) 2003 by Bitstream, Inc. All Rights Reserved. Bitstream Vera is a trademark of Bitstream, Inc." and "DejaVu changes are in public domain", and it carries the whole Bitstream Vera permission notice, so that notice travels inside the file. The licence does not allow the font to be sold by itself, and a modified copy may not use the names Bitstream or Vera.

gifenc is Copyright (c) 2017 Matt DesLauriers under the MIT licence (`rust/crates/iris-js/assets/gifenc/LICENSE.md`,
verbatim). Its colour quantiser is "Modified from" mcychan/PnnQuant.js, published under the Mozilla Public
License 2.0, so the concluded licence of the file is `MIT AND MPL-2.0` and the MPL text ships beside it
(`rust/crates/iris-js/assets/gifenc/MPL-2.0.txt`, `NOTICE`, which also credits the LZW encoder's authors from its header
comment). **That conclusion is an engineer's reading of the file's lineage, not legal review.** The file is unedited upstream build output, pinned by SHA-256
in `rust/crates/iris-js/assets/MANIFEST.json`, in the Rust loader (`rust/crates/iris-media/src/cut/vendor.rs`) and in `bin/tests/test_vendor.py`, checked by `bin/gate`
(`bin/vendor-check`) and re-hashed every time `--gif` runs. It runs only in a network-blackholed scratch
browser target, never on a verdict path. gifenc keeps its own licence: the project licence above does not
apply to `rust/crates/iris-js/assets/gifenc/` and gifenc is not relicensed by it. The protocol files keep theirs too: the BSD notice beside them is the upstream
`LICENSE` of devtools-protocol, unedited, and the generated Rust that follows from them is covered by it as well as by the project licence. Wherever iris is distributed (a copy, a mirror,
a package), these files and notices must travel with it.

Unicode data: `rust/crates/iris-verdict/src/unicode_tables.rs` and `rust/crates/iris-script/src/unicode_tables.rs` are generated from the Unicode Character Database 13.0.0 (general categories, NFKC decompositions, combining classes), and `rust/crates/iris-ritual/src/nameprep_tables.rs` from the RFC 3454 stringprep tables and the Unicode 3.2.0 data; the Unicode data is Copyright (c) Unicode, Inc. and used under the Unicode licence (https://www.unicode.org/copyright.html).

