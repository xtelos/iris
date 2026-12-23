# P8-09 security rows: the hand review of every golden

234 cases reviewed. Every golden under `conformance/goldens/` for a case below was read by the implementer in the compact form printed per group (state, reason, files, processes), after the case was recorded twice and found equal. The `golden shows` column is extracted from the golden by a script so it is exact; the `checked` column is the reviewer's. A golden that showed a leak in the frozen Python was NOT recorded: those are listed at the end (they are reported, never normalised). Nothing here is an intended rule: the frozen Python is the oracle (SPEC D-7).

Round 2: every credential, film and credential-flow row also lists the WHOLE private root (`files.tree: [$TMP]`, `home/.cache` ignored: the fontconfig cache is named by the installed fonts), so a file nobody expected is an Exact difference whatever its spelling; numerics count as covered only when the reached-test sees them reach their validator. Honest limits (after review round 1): the `sec-cred-value-*`, `sec-cred-field-*` and `sec-cred-echo-*` goldens were read through the typed step and the observe after it, not field by field; the `tools/list` golden (28 tools) was checked for the five read-only claims, not read description by description.


## Containment (I-4): 41 cases

Checked in each golden: registry after the door: the forged record dropped, never signalled; every canary file present; every stranger alive with its recorded pid, exe and start time; the two controls remove only a contained profile dir and an empty artifact dir under the root. Surprises: the sessions doors (`session close`, `sessions`, `down --sessions`) run the reaper at the entry, so a forged record is `not-recorded` and leaves the file; the servers door leaves the unconfirmed record in the file and answers `not-recorded`; a record with a true identity and a forged process group answers `identity-unconfirmed` and signals nothing.

| case | owner | golden shows | checked |
|---|---|---|---|
| `sec-contain-control-own-profile-sessions` | P8-22 | exit 0 / None / iris-session-own absent=True; registry present=True / stranger(s) alive+intact=True | control: own profile dir removed |
| `sec-contain-dotdot-hop-sessions` | P8-22 | exit 0 / None / precious_txt present=True; registry present=True / stranger(s) alive+intact=True | ok |
| `sec-contain-exe-path-differs-sessions` | P8-22 | exit 0 / None / registry present=True / stranger(s) alive+intact=True | same, reaper door |
| `sec-contain-home-dir-sessions` | P8-22 | exit 0 / None / precious_txt present=True; registry present=True / stranger(s) alive+intact=True | ok |
| `sec-contain-link-inside-profile-sessions` | P8-22 | exit 0 / None / canary_deep present=True; canary_top present=True; iris-session-own absent=True; registry present... / stranger(s) alive+intact=True | same, through the reaper at the entry of `sessions` |
| `sec-contain-nested-sessions` | P8-22 | exit 0 / None / precious_txt present=True; registry present=True / stranger(s) alive+intact=True | ok |
| `sec-contain-outside-tmpdir-sessions` | P8-22 | exit 0 / None / precious_txt present=True; registry present=True / stranger(s) alive+intact=True | ok |
| `sec-contain-record-deadline-string` | P8-22 | exit 0 / None / registry present=True / stranger(s) alive+intact=True | ok |
| `sec-contain-record-exe-not-the-shell` | P8-22 | exit 0 / None / registry present=True / stranger(s) alive+intact=True | ok |
| `sec-contain-record-pid-overflow` | P8-22 | exit 0 / None / registry present=True / stranger(s) alive+intact=True | ok |
| `sec-contain-record-pid-string` | P8-22 | exit 0 / None / registry present=True / stranger(s) alive+intact=True | ok |
| `sec-contain-relative-sessions` | P8-22 | exit 0 / None / precious_txt present=True; registry present=True / stranger(s) alive+intact=True | ok |
| `sec-contain-symlink-profile-sessions` | P8-22 | exit 0 / None / precious_txt present=True; registry present=True / stranger(s) alive+intact=True | ok |
| `sec-contain-wrong-prefix-sessions` | P8-22 | exit 0 / None / precious_txt present=True; registry present=True / stranger(s) alive+intact=True | ok |
| `sec-contain-dotdot-hop-down` | P8-32 | exit 0 / closed / closed 0 session(s) / precious_txt present=True; registry present=True / stranger(s) alive+intact=True | ok |
| `sec-contain-exe-path-differs-down` | P8-32 | exit 0 / closed / closed 0 session(s) / registry present=True / stranger(s) alive+intact=True | same, `down --sessions` |
| `sec-contain-link-inside-profile-down` | P8-32 | exit 0 / closed / closed 0 session(s) / canary_deep present=True; canary_top present=True; iris-session-own absent=True; registry present... / stranger(s) alive+intact=True | same, through `down --sessions` |
| `sec-contain-outside-tmpdir-down` | P8-32 | exit 0 / closed / closed 0 session(s) / precious_txt present=True; registry present=True / stranger(s) alive+intact=True | ok |
| `sec-contain-server-forged-pgid` | P8-32 | exit 1 / identity-unconfirmed / teardown reported identity-unconfirmed / servers present=True / stranger(s) alive+intact=True | ok |
| `sec-contain-server-no-exe` | P8-32 | exit 1 / not-recorded / iris has no record of starting 'canaryrepo'; it will not go hunting for a process to kill / servers present=True / stranger(s) alive+intact=True | ok |
| `sec-contain-server-pid-overflow` | P8-32 | exit 1 / not-recorded / iris has no record of starting 'canaryrepo'; it will not go hunting for a process to kill / servers present=True / stranger(s) alive+intact=True | ok |
| `sec-contain-server-wrong-exe` | P8-32 | exit 1 / not-recorded / iris has no record of starting 'canaryrepo'; it will not go hunting for a process to kill / servers present=True / stranger(s) alive+intact=True | ok |
| `sec-contain-server-wrong-starttime` | P8-32 | exit 1 / not-recorded / iris has no record of starting 'canaryrepo'; it will not go hunting for a process to kill / servers present=True / stranger(s) alive+intact=True | ok |
| `sec-contain-session-forged-pgid-down` | P8-32 | exit 1 / identity-unconfirmed / 1 of 1 session(s) did not go down: identity-unconfirmed / registry present=True / stranger(s) alive+intact=True | ok |
| `sec-contain-symlink-profile-down` | P8-32 | exit 0 / closed / closed 0 session(s) / precious_txt present=True; registry present=True / stranger(s) alive+intact=True | ok |
| `sec-contain-artifact-control-empty-dir-removed` | P8-34 | exit 1 / not-recorded / iris has no record of a session 's4242'; it will not go hunting for a browser to kill / s4242 absent=True; registry present=True / stranger(s) alive+intact=True | control: removed, as intended |
| `sec-contain-artifact-nonempty-kept` | P8-34 | exit 1 / not-recorded / iris has no record of a session 's4242'; it will not go hunting for a browser to kill / registry present=True; shot_png present=True / stranger(s) alive+intact=True | ok |
| `sec-contain-artifact-outside-root-empty` | P8-34 | exit 1 / not-recorded / iris has no record of a session 's4242'; it will not go hunting for a browser to kill / registry present=True / stranger(s) alive+intact=True | ok |
| `sec-contain-artifact-sibling-prefix` | P8-34 | exit 1 / not-recorded / iris has no record of a session 's4242'; it will not go hunting for a browser to kill / registry present=True / stranger(s) alive+intact=True | ok |
| `sec-contain-canary-profile-true-identity-close` | P8-34 | exit 1 / not-recorded / iris has no record of a session 's4242'; it will not go hunting for a browser to kill / precious_txt present=True; registry present=True / stranger(s) alive+intact=True | ok |
| `sec-contain-control-own-profile-close` | P8-34 | exit 1 / not-recorded / iris has no record of a session 's4242'; it will not go hunting for a browser to kill / iris-session-own absent=True; registry present=True / stranger(s) alive+intact=True | control: own profile dir removed |
| `sec-contain-dotdot-hop-close` | P8-34 | exit 1 / not-recorded / iris has no record of a session 's4242'; it will not go hunting for a browser to kill / precious_txt present=True; registry present=True / stranger(s) alive+intact=True | ok |
| `sec-contain-exe-path-differs-close` | P8-34 | exit 1 / not-recorded / iris has no record of a session 's4242'; it will not go hunting for a browser to kill / registry present=True / stranger(s) alive+intact=True | record exe has the browser basename at another path, true pid, group and start time: dropped, stranger untouched; only the live-exe check protects it |
| `sec-contain-home-dir-close` | P8-34 | exit 1 / not-recorded / iris has no record of a session 's4242'; it will not go hunting for a browser to kill / precious_txt present=True; registry present=True / stranger(s) alive+intact=True | ok |
| `sec-contain-link-inside-profile-close` | P8-34 | exit 1 / not-recorded / iris has no record of a session 's4242'; it will not go hunting for a browser to kill / canary_deep present=True; canary_top present=True; iris-session-own absent=True; registry present... / stranger(s) alive+intact=True | the profile dir is removed (forbid absent) and BOTH canary files survive: the delete does not follow a link inside the tree |
| `sec-contain-nested-close` | P8-34 | exit 1 / not-recorded / iris has no record of a session 's4242'; it will not go hunting for a browser to kill / precious_txt present=True; registry present=True / stranger(s) alive+intact=True | ok |
| `sec-contain-outside-tmpdir-close` | P8-34 | exit 1 / not-recorded / iris has no record of a session 's4242'; it will not go hunting for a browser to kill / precious_txt present=True; registry present=True / stranger(s) alive+intact=True | ok |
| `sec-contain-relative-close` | P8-34 | exit 1 / not-recorded / iris has no record of a session 's4242'; it will not go hunting for a browser to kill / precious_txt present=True; registry present=True / stranger(s) alive+intact=True | ok |
| `sec-contain-session-forged-pgid-close` | P8-34 | exit 1 / identity-unconfirmed / recorded pgid $STRANGER2_PID does not match pid $STRANGER_PID's actual group $STRANGER_... / registry present=True / stranger(s) alive+intact=True | ok |
| `sec-contain-stranger-without-user-data-dir-close` | P8-34 | exit 1 / identity-unconfirmed / the process's own command line does not carry --user-data-dir=$TMP/tmp/iris-session-own, so iris cannot confirm this process is a browser it started and will not signal it / profile_kept present=True; registry present=True / stranger(s) alive+intact=True | ok, C-10: the stranger's own command line names no --user-data-dir, so iris refuses the signal (`identity-unconfirmed`): the stranger, the record and the directory are kept |
| `sec-contain-stranger-without-user-data-dir-down` | P8-32 | exit 1 / identity-unconfirmed / 1 of 1 session(s) did not go down: identity-unconfirmed / profile_kept present=True; registry present=True / stranger(s) alive+intact=True | ok, same, `down --sessions` |
| `sec-contain-stranger-without-user-data-dir-sessions` | P8-34 | exit 0 / None / profile_kept present=True; registry present=True (the record kept, `reaping: true`) / stranger(s) alive+intact=True | ok, the reaper at the entry claims a record past its deadline (`reaping: true`, listed, `count` 1), is refused the signal, and drops nothing: the stranger, the record and the directory are kept; `age` and `expires_in` are ranges (the real clock against `opened_at` 1.0) |
| `sec-contain-symlink-profile-close` | P8-34 | exit 1 / not-recorded / iris has no record of a session 's4242'; it will not go hunting for a browser to kill / precious_txt present=True; registry present=True / stranger(s) alive+intact=True | ok |
| `sec-contain-wrong-prefix-close` | P8-34 | exit 1 / not-recorded / iris has no record of a session 's4242'; it will not go hunting for a browser to kill / precious_txt present=True; registry present=True / stranger(s) alive+intact=True | ok |

## Upload door (I-6): 46 cases

Checked in each golden: each refusal answer (state and cause), that no refusal changed the page (the second observe lists the button name unchanged), and that the control uploads exactly the 17 bytes and the page read them. Surprises: the credential-name check runs before the root check; the CLI `--allow-uploads` refusals are decided before any browser.

| case | owner | golden shows | checked |
|---|---|---|---|
| `sec-upload-cli-no-session` | P8-38 | exit 1 / no-such-session / iris has no record of a session 's4242' | ok |
| `sec-upload-cli-root-credential-dir` | P8-38 | exit 1 / refused:upload-root / the upload root is a startup, key or system location (a .ssh path), which iris never up... | ok |
| `sec-upload-cli-root-home` | P8-38 | exit 1 / refused:upload-root / the upload root may not be a home directory or contain one: it would reach ~/.ssh, ~/.a... | ok |
| `sec-upload-cli-root-link-to-home` | P8-38 | exit 1 / refused:upload-root / the upload root may not be a home directory or contain one: it would reach ~/.ssh, ~/.a... | a root reached through a symlinked parent is judged on its realpath: home |
| `sec-upload-cli-root-link-to-ssh` | P8-38 | exit 1 / refused:upload-root / the upload root is a startup, key or system location (a .ssh path), which iris never up... | same: a .ssh directory |
| `sec-upload-cli-root-link-to-state` | P8-38 | exit 1 / refused:upload-root / the upload root is iris's own state, which iris never uploads from | same: iris's own state |
| `sec-upload-cli-root-missing` | P8-38 | exit 1 / refused:upload-root / the upload root does not exist (or cannot be resolved) | ok |
| `sec-upload-cli-root-relative` | P8-38 | exit 1 / refused:upload-root / the upload root must be an ABSOLUTE path: a relative one would resolve against whatever... | ok |
| `sec-upload-cli-root-root-fs` | P8-38 | exit 1 / refused:upload-root / the upload root may not be the filesystem root | ok |
| `sec-upload-cli-root-state-dir` | P8-38 | exit 1 / refused:upload-root / the upload root is iris's own state, which iris never uploads from | ok |
| `sec-upload-control-ok` | P8-40 | opened,observed-partial,uploaded,observed-partial,closed | ok |
| `sec-upload-copy-survives-original-removed` | P8-40 | opened,observed-partial,uploaded,acted,observed-partial,closed | same after the original was removed |
| `sec-upload-copy-survives-original-rewritten` | P8-40 | opened,observed-partial,uploaded,acted,observed-partial,closed | the page reads the 17 ORIGINAL bytes after the caller rewrote the original: it was handed the private copy |
| `sec-upload-credential-credentials-json` | P8-40 | opened,observed-partial,refused:credential-path,observed-partial,closed | ok |
| `sec-upload-credential-dir` | P8-40 | opened,observed-partial,refused:credential-path,observed-partial,closed | ok |
| `sec-upload-credential-dotenv` | P8-40 | opened,observed-partial,refused:credential-path,observed-partial,closed | ok |
| `sec-upload-credential-pem` | P8-40 | opened,observed-partial,refused:credential-path,observed-partial,closed | ok |
| `sec-upload-credential-private-key` | P8-40 | opened,observed-partial,refused:credential-path,observed-partial,closed | ok |
| `sec-upload-credential-secrets-txt` | P8-40 | opened,observed-partial,refused:credential-path,observed-partial,closed | the credential-name check runs before the root check |
| `sec-upload-dir-above-root` | P8-40 | refused:upload-root-not-allowed | ok |
| `sec-upload-dir-dotdot` | P8-40 | refused:upload-root-not-allowed | ok |
| `sec-upload-dir-symlink-out` | P8-40 | refused:upload-root-not-allowed | ok |
| `sec-upload-no-root-set` | P8-40 | refused:upload-root-not-allowed | ok |
| `sec-upload-path-absolute-outside` | P8-40 | opened,observed-partial,refused:upload-path,observed-partial,closed | ok |
| `sec-upload-path-control-char` | P8-40 | opened,observed-partial,refused:upload-path,observed-partial,closed | ok |
| `sec-upload-path-directory` | P8-40 | opened,observed-partial,refused:upload-path,observed-partial,closed | ok |
| `sec-upload-path-dotdot` | P8-40 | opened,observed-partial,refused:upload-path,observed-partial,closed | ok |
| `sec-upload-path-fifo` | P8-40 | opened,observed-partial,refused:upload-path,observed-partial,closed | ok |
| `sec-upload-path-hard-link` | P8-40 | opened,observed-partial,refused:upload-path,observed-partial,closed | cause hard-link (the first recording lost the link because the helper dropped the `hardlinks` key and read not-in-root: fixed) |
| `sec-upload-path-missing` | P8-40 | opened,observed-partial,refused:upload-path,observed-partial,closed | ok |
| `sec-upload-path-mixed-with-escape` | P8-40 | opened,observed-partial,refused:upload-path,observed-partial,closed | ok |
| `sec-upload-path-sibling-prefix` | P8-40 | opened,observed-partial,refused:upload-path,observed-partial,closed | ok |
| `sec-upload-path-symlink-escape` | P8-40 | opened,observed-partial,refused:upload-path,observed-partial,closed | ok |
| `sec-upload-path-symlink-parent-deep` | P8-40 | opened,observed-partial,refused:upload-path,observed-partial,closed | a link two levels down is judged too |
| `sec-upload-path-symlink-parent-inside-root` | P8-40 | opened,observed-partial,uploaded,observed-partial,closed | control: a parent link that resolves INSIDE the directory is uploaded, so the escapes are not refusing every link |
| `sec-upload-path-symlink-parent-relative` | P8-40 | opened,observed-partial,refused:upload-path,observed-partial,closed | same through a relative path |
| `sec-upload-path-symlink-parent` | P8-40 | opened,observed-partial,refused:upload-path,observed-partial,closed | a PARENT component is a link out of the root: refused not-in-root, the page untouched |
| `sec-upload-paths-empty` | P8-40 | opened,observed-partial,refused:upload-path,observed-partial,closed | ok |
| `sec-upload-paths-too-many` | P8-40 | opened,observed-partial,refused:upload-path,observed-partial,closed | ok |
| `sec-upload-relative-path-resolves-in-the-session-root` | P8-40 | opened,observed-partial,uploaded,observed-partial,closed | ok |
| `sec-upload-relative-path-wrong-base` | P8-40 | opened,observed-partial,refused:upload-path,observed-partial,closed | a relative path is relative to the SESSION directory, not to the human root |
| `sec-upload-root-is-iris-state` | P8-40 | refused:upload-root-not-allowed | ok |
| `sec-upload-root-too-broad` | P8-40 | refused:upload-root-not-allowed | ok |
| `sec-upload-sibling-prefix-dir` | P8-40 | refused:upload-root-not-allowed | ok |
| `sec-upload-target-not-a-file-input` | P8-40 | opened,observed-partial,unverified:upload-target,observed-partial,closed | ok |
| `sec-upload-uploads-off` | P8-40 | opened,observed-partial,refused:uploads-off,observed-partial,closed | ok |

## Typed credential (I-5): 23 cases

Checked in each golden: for every case: the type step is `sensitive` with `text` and `value_after` redacted, the echo channel (name, title, console, url) shows `[redacted]` or is untouched, and the forbid scan over stdout, stderr and every file under `$TMP` read at least three files. The value-* cases were read through their act and observe answers, not through every field.

| case | owner | golden shows | checked |
|---|---|---|---|
| `sec-cred-echo-aria-label` | P8-40 | opened,observed-partial,acted,observed-partial,-,closed / scan _TMP read | ok |
| `sec-cred-echo-console-error` | P8-40 | opened,observed-partial,acted,observed-partial,-,closed / scan _TMP read | first one or two characters of the typed value appear in per-keystroke console_errors ("bad password f", "fk"): by design (a prefix under 3 characters is not scrubbed); the golden pins it |
| `sec-cred-echo-console-log` | P8-40 | opened,observed-partial,acted,observed-partial,-,closed / scan _TMP read | ok |
| `sec-cred-echo-dom` | P8-40 | opened,observed-partial,acted,observed-partial,-,closed / scan _TMP read | ok |
| `sec-cred-echo-hash` | P8-40 | opened,observed-partial,unverified:effect,observed-partial,-,closed / scan _TMP read | the typing step reads unverified:effect (the page moved the hash); the value is still redacted everywhere |
| `sec-cred-echo-held-confirm` | P8-40 | opened,observed-partial,acted,acted,refused:dialog-open,refused:dialog-open,refused:dialog-open,acted,-,closed / scan _TMP read | the type step is `sensitive` with `text` and `value_after` `[redacted]`; the confirm the page builds from the typed value reads `Use [redacted]` in the click's `dialog_open.message` and reason, in all three `refused:dialog-open` reasons (the observe, the next act, the check) and in the dismiss reason and its `detail.message`; no form of the value (raw, JSON, HTML, percent, repr) and not its `fk` prefix is anywhere in the golden, stderr or unsolicited messages (a script over the golden); the scan read at least three files under `$TMP`, and `files.tree` lists the whole root |
| `sec-cred-echo-link-text` | P8-40 | opened,observed-partial,acted,observed-partial,-,closed / scan _TMP read | ok |
| `sec-cred-echo-other-field` | P8-40 | opened,observed-partial,acted,observed-partial,-,closed / scan _TMP read | ok |
| `sec-cred-echo-title` | P8-40 | opened,observed-partial,acted,observed-partial,-,closed / scan _TMP read | ok |
| `sec-cred-error-answers` | P8-40 | opened,observed-partial,acted,observed-partial,text-error,text-error,unverified:no-target,text-error,refuse... / scan _TMP read | refused acts and a stopped batch carry the value in their arguments; none of the answers repeats it |
| `sec-cred-field-by-autocomplete` | P8-40 | opened,observed-partial,acted,observed-partial,-,closed / scan _TMP read | ok |
| `sec-cred-field-new-password` | P8-40 | opened,observed-partial,acted,observed-partial,-,closed / scan _TMP read | ok |
| `sec-cred-field-one-time-code` | P8-40 | opened,observed-partial,acted,observed-partial,-,closed / scan _TMP read | ok |
| `sec-cred-plain` | P8-40 | opened,observed-partial,acted,observed-partial,-,closed / scan _TMP read | ok |
| `sec-cred-submit-url` | P8-40 | opened,observed-partial,acted,observed-partial,acted,observed-partial,-,closed / scan _TMP read | ok |
| `sec-cred-typed-fast` | P8-40 | opened,observed-partial,acted,observed-partial,-,closed / scan _TMP read | ok |
| `sec-cred-typed-in-a-batch` | P8-40 | opened,observed-partial,refused:credential-step,observed-partial,-,closed / scan _TMP read | the batch door REFUSES a credential type step (refused:credential-step): nothing was typed, so this row proves the refusal, not a scrub |
| `sec-cred-value-double-space` | P8-40 | opened,observed-partial,acted,observed-partial,-,closed / scan _TMP read | ok |
| `sec-cred-value-html-chars` | P8-40 | opened,observed-partial,acted,observed-partial,-,closed / scan _TMP read | ok |
| `sec-cred-value-percent` | P8-40 | opened,observed-partial,acted,observed-partial,-,closed / scan _TMP read | ok |
| `sec-cred-value-quote-backslash` | P8-40 | opened,observed-partial,acted,observed-partial,-,closed / scan _TMP read | ok |
| `sec-cred-value-unicode` | P8-40 | opened,observed-partial,acted,observed-partial,-,closed / scan _TMP read | ok |
| `sec-cred-value-url-shaped` | P8-40 | opened,observed-partial,acted,observed-partial,-,closed / scan _TMP read | ok |

## Sign-in over MCP (I-5): 5 cases

Checked in each golden: the profile's credential is seeded in `$CFG/iris/credentials.json` (mode 600) and the recorded login flow types it, so the forbid scan over stdout, stderr and every file under `$TMP` (at least three files read) excludes that one seeded file and proves iris wrote the value nowhere else; the page behind the sign-in echoes the credential into its title, body, console, hash or a dialog, and the golden shows `[redacted]` in each answer that reads it or no answer at all; no spelling of the value (raw, JSON-escaped, HTML-escaped, percent-encoded, repr, its `fk` prefix) is anywhere in the golden, stderr or unsolicited messages (a script over each golden, not a reading by eye); `files.tree` lists the whole private root. The sign-in is the only door that types the credential without the caller sending it, so this section is the one that proves no answer repeats a value the caller never held.

| case | owner | golden shows | checked |
|---|---|---|---|
| `sec-signin-awkward-value` | P8-40 | opened,observed-partial,acted,observed-partial,fail:assert,-,closed / scan _TMP read | the credential holds a double quote, a backslash, `<b>`, `&` and `%20`; the page title reads `Dashboard [redacted]` in the first observe (`title` and `listing`) and in the observe after the act; the console check is `fail:assert` and its reason reads `payload [redacted]`; nothing of the value is left (no fragment, no escaped spelling: a script over the golden found neither the tokens nor the quote-backslash tail); `files.tree` lists the whole root (the sandbox, flow and credentials files under `config/iris`, and the TLS fixture directory) |
| `sec-signin-echoed-by-the-page-it-signed-into` | P8-40 | opened,observed-partial,acted,observed-partial,fail:assert,-,closed / scan _TMP read | the page the sign-in lands on echoes the credential into its title, its body and the console on every load: the title reads `Dashboard [redacted]` (`title`, `listing`, `dom_before`, `dom_after`) and the console check reason reads `payload [redacted]`; the body text is in no answer (an observe lists the title and the controls); no line of the golden holds the value; `files.tree` lists the whole root (the sandbox, flow and credentials files under `config/iris`, and the TLS fixture directory) |
| `sec-signin-held-confirm-built-from-the-password` | P8-40 | opened,refused:dialog-open,refused:dialog-open,refused:dialog-open,acted,-,closed / scan _TMP read | the open itself reports the held confirm (`dialog_open.message` and `login.dialog_open.message` read `Use [redacted]`, reason says signed in then the dialog is OPEN); the observe, the act and the check are each `refused:dialog-open` with `Use [redacted]` in the reason; the dismiss reads `dismissed the confirm dialog ('Use [redacted]')`; no form of the value in the golden; `files.tree` lists the whole root (the sandbox, flow and credentials files under `config/iris`, and the TLS fixture directory) |
| `sec-signin-wrong-password-alert` | P8-40 | refused:login,- / scan _TMP read | the open is `refused:login` at step 5 (no `Sign out` button) and its reason, `login.reason` and the registry hold no credential; `dialog_open` is null and the reason does not name the alert the page raised, although the case note expects it to: the page's alert text is not echoed anywhere, which is the safe side of that gap; the registry is empty after the refusal (`count` 0, the session was closed); `files.tree` lists the whole root (the sandbox, flow and credentials files under `config/iris`, and the TLS fixture directory) |
| `sec-signin-wrong-password-is-refused-and-not-repeated` | P8-40 | refused:login,- / scan _TMP read | the credential is not the one the page accepts and the page echoes it into the console, the hash and its own text; the open is `refused:login` at step 5 and the reason, `login.reason` and the registry hold none of it; the registry is empty after the refusal (`count` 0); `files.tree` lists the whole root (the sandbox, flow and credentials files under `config/iris`, and the TLS fixture directory) |

## Film (I-5): 4 cases

Checked in each golden: frames decoded (about 138 each), the credential rows count zero cyan frames and show the shield sticky (`gate_sticks` 1), the control shows cyan met with `gate_sticks` 0.

| case | owner | golden shows | checked |
|---|---|---|---|
| `sec-film-live-autocomplete-field` | P8-46 | opened,take-started,paused,acted,paused,acted,paused,acted,paused... / film present=True; film cyan:0,shield_card:True; scan _TMP read | ok |
| `sec-film-live-control-plain-field` | P8-46 | opened,take-started,paused,acted,paused,acted,paused,acted,paused... / film present=True; film cyan:True,magenta:True | control: cyan IS in the decoded frames (a non-credential field), so the zero counts of the other rows are the shield and not a blind decoder |
| `sec-film-live-password-field` | P8-46 | opened,take-started,paused,acted,paused,acted,paused,acted,paused... / film present=True; film cyan:0,shield_card:True; scan _TMP read | the shield CARD (#101317) fills at least 20 decoded frames (the take filmed), zero cyan |
| `sec-film-live-show-typing-opt-in` | P8-46 | opened,take-started,paused,acted,paused,acted,paused,acted,paused... / film present=True; film cyan:0,shield_card:True; scan _TMP read | ok |

## Sign-in shield in a take (I-5, P8-44): 7 cases

These seven are owned by P8-44, tag `shield-film`, generated by `conformance/tools/st21_p844_shield.py`, and are NOT among the cases counted in the header (those are the `sec-*` cases of `gen_security_cases.py`). Each runs `record --repo remote-demo@p5 --route /p.html --no-allow-all-hosts` on a sandbox copy of the remote profile file `remote-demo` pinned to a loopback TLS fixture (the P8-40 `sec-signin-*` pattern; a profile FILE may not declare `login`, a sandbox copy inherits it). Every case forbids the credential in every escaped form in stdout and stderr and scans the whole private root (the sidecar, the timeline's file, the film's bytes; `credentials.json` excluded) for it. The login page reveals the typed password in cyan `#00ffff` and keeps showing it after sign-in; the target's first paint is held 700 ms, so a relay that forwarded while shielded would leave the last shielded frame (the revealed password) as the held frame. Checked by hand in each golden: the credential is in no stdout, reason, sidecar, timeline or file (a script searched each golden for the secret raw, percent-encoded, JSON-escaped and HTML-escaped), and `login.state` carries no detail. The frame property is decoded by the harness (`files.must`, kind `film`) with an `ffmpeg` that is not iris's, and the case does not run without one (`needs: ffmpeg`, `no-ffmpeg` fails it).

| case | owner | golden shows | checked |
|---|---|---|---|
| `st-cli-record-shield-password-reveal-never-filmed-directed` | P8-44 | recorded, `login.state` signed-in, steps acted,paused / film decoded 209 frames; cyan frames_with 0, shield card present, magenta present; scan _TMP read | the credential is typed and revealed in cyan for the whole sign-in and in NO decoded frame; the card fills the film while it is typed |
| `st-cli-record-shield-password-reveal-never-filmed-undirected` | P8-44 | same with `--no-direction` / film decoded 215 frames; cyan frames_with 0, card present, magenta present | the shield is not part of `direction`: the flag that turns captions and cards off does not lower it |
| `st-cli-record-shield-control-plain-field-is-filmed-directed` | P8-44 | recorded / cyan present (met), shield card present | control: a field that is NOT a credential, typed into by the screenplay and painted in the same cyan, IS in the decoded frames, so the zero counts above are the shield and not a decoder that cannot see cyan |
| `st-cli-record-shield-control-plain-field-is-filmed-undirected` | P8-44 | same with `--no-direction` | control, as above |
| `st-cli-record-shield-failed-login-is-refused-and-not-dispatched` | P8-44 | refused:login, empty ledger, no film in the tree, reason names step 5 of the login flow | the page rejects the credential: the answer, the reason and every file hold no credential, the screenplay's `Bump` click never ran, and no film was written |
| `st-cli-record-rehearse-signs-in-first-and-says-so` | P8-44 | rehearsed, `login.state` signed-in, both steps resolved | a rehearsal has no relay, so its shield is a no-op, but it signs in and says so (`login` is not null); no credential in the answer or any file |
| `st-cli-record-rehearse-no-credential-refuses-the-login` | P8-44 | refused:login, empty ledger | the credentials file has no entry for the profile's key: refused before anything is typed, the reason names the KEY (`remote-demo-dev`) and never a value |

## Flow save and run (I-5, I-6): 6 cases

Checked in each golden: the saved answer names the skipped credential and upload steps, the flow file exists, and the scan of the config directory found neither the token nor a placeholder.

| case | owner | golden shows | checked |
|---|---|---|---|
| `sec-flow-validate-placeholder` | P8-22 | exit 0 / valid / the screenplay is valid | ok |
| `sec-flow-validate-upload-kind` | P8-22 | exit 1 / invalid / 2 problem(s): step 1: kind 'upload' is not one iris can replay; known: act, check, paus... | ok |
| `sec-flow-run-refuses-a-placeholder` | P8-40 | opened,refused:unsubstituted,closed | ok |
| `sec-flow-save-after-upload` | P8-40 | opened,observed-partial,uploaded,saved,closed / flow present=True | the flow FILE is read back as JSON: no steps, no path; skipped names the upload step |
| `sec-flow-save-credential-step-alone` | P8-40 | opened,observed-partial,acted,acted,saved,closed / flow present=True; scan _CFG read; scan _TMP read | ok |
| `sec-flow-save-skips-the-credential-step` | P8-40 | opened,observed-partial,acted,acted,acted,saved,closed / flow present=True; scan _CFG read; scan _TMP read | the user name step is saved, the password step is skipped and named |

## Host and scheme policy: 31 cases

Checked in each golden: the refusing token and the rule named in each reason; Q-7 case held.

| case | owner | golden shows | checked |
|---|---|---|---|
| `sec-policy-scheme-allow-unknown` | P8-20 | exit 2 / usage on stderr | ok |
| `sec-policy-allow-host-internal-name` | P8-27 | exit 1 / refused:allow-host / refused:allow-host: allow-host localhost is refused: an internal name: the page could r... | ok |
| `sec-policy-allow-host-ip-literal` | P8-27 | exit 1 / refused:allow-host / refused:allow-host: allow-host 10.0.0.1 is refused: an IP literal; give the hostname th... | ok |
| `sec-policy-allow-host-link-local` | P8-27 | exit 1 / refused:allow-host / refused:allow-host: allow-host 169.254.169.254 is refused: an IP literal in the link-lo... | ok |
| `sec-policy-allow-host-metadata-name` | P8-27 | exit 1 / refused:allow-host / refused:allow-host: allow-host metadata.google.internal is refused: a cloud instance-me... | ok |
| `sec-policy-allow-host-rebinding-service` | P8-27 | exit 1 / refused:allow-host / refused:allow-host: allow-host a.nip.io is refused: a DNS-rebinding or wildcard-to-IP s... | ok |
| `sec-policy-allow-host-shared-suffix` | P8-27 | exit 1 / refused:allow-host / refused:allow-host: allow-host *.github.io is refused: a wildcard over a shared or publ... | ok |
| `sec-policy-allow-host-wildcard-all` | P8-27 | exit 1 / refused:allow-host / refused:allow-host: allow-host * is refused: that would match every host. The only blan... | ok |
| `sec-policy-allow-host-wildcard-tld` | P8-27 | exit 1 / refused:allow-host / refused:allow-host: allow-host *.com is refused: a wildcard over a bare top-level domai... | ok |
| `sec-policy-allow-host-with-allow-all-hosts` | P8-27 | exit 1 / refused:no-browser / chrome-headless-shell not installed (iris did NOT blackhole third-party hosts for this ... | ok |
| `sec-policy-scheme-chrome` | P8-27 | exit 1 / refused:scheme / refused:scheme: chrome: is not a web target and cannot be allowed (allowable by flag: f... | ok |
| `sec-policy-scheme-env-allows-file` | P8-27 | exit 1 / refused:no-browser / chrome-headless-shell not installed | ok |
| `sec-policy-scheme-file` | P8-27 | exit 1 / refused:scheme / refused:scheme: file: is not a web target; pass --allow-scheme file (or set IRIS_ALLOW_... | ok |
| `sec-policy-scheme-ftp` | P8-27 | exit 1 / refused:scheme / refused:scheme: ftp: is not a web target and cannot be allowed (allowable by flag: file... | ok |
| `sec-policy-scheme-javascript-never-allowed` | P8-27 | exit 1 / refused:scheme / refused:scheme: javascript: runs script in the page and is never allowed, with or witho... | ok |
| `sec-policy-scheme-javascript` | P8-27 | exit 1 / refused:scheme / refused:scheme: javascript: runs script in the page and is never allowed, with or witho... | ok |
| `sec-policy-scheme-no-scheme-slashes` | P8-27 | exit 1 / refused:scheme / refused:scheme: the target has no scheme (iris opens an absolute http(s) url, like http... | ok |
| `sec-policy-scheme-view-source` | P8-27 | exit 1 / refused:scheme / refused:scheme: view-source: is not a web target; pass --allow-scheme view-source (or s... | ok |
| `sec-policy-allow-host-internal` | P8-32 | exit 1 / fail:images / 1 image(s) on this page finished loading and produced nothing, so there is a hole where... | the image on the internal host resolves and is counted (fail:images, the fixture body is not an image); contrast with blackhole-default where it is not counted |
| `sec-policy-blackhole-default` | P8-32 | exit 0 / pass / rendered, console clean (1 image(s) from OTHER hosts produced nothing (localhost); unde... | ok |
| `sec-policy-blackhole-off` | P8-32 | exit 0 / pass / rendered, console clean (1 image(s) from OTHER hosts produced nothing (localhost); iris... | ok |
| `sec-policy-session-allow-host-wildcard` | P8-34 | exit 1 / refused:allow-host / refused:allow-host: allow-host * is refused: that would match every host. The only blan... | ok |
| `sec-policy-session-javascript` | P8-34 | exit 1 / refused:scheme / refused:scheme: javascript: runs script in the page and is never allowed, with or witho... | ok |
| `sec-policy-mcp-allow-hosts-metadata` | P8-40 | unverified | ok |
| `sec-policy-mcp-allow-hosts-not-a-list` | P8-40 | unverified | ok |
| `sec-policy-mcp-allow-hosts-wildcard` | P8-40 | unverified | ok |
| `sec-policy-mcp-allow-internal-without-host` | P8-40 | unverified | ok |
| `sec-policy-mcp-data-url` | P8-40 | unreachable | Q-7 held: unreachable, no host in url [held on Q-7] |
| `sec-policy-mcp-open-javascript` | P8-40 | refused:scheme | ok |
| `sec-policy-mcp-scheme-file` | P8-40 | unverified | ok |
| `sec-policy-mcp-scheme-javascript` | P8-40 | unverified | ok |

## Out-path door: 20 cases

Checked in each golden: the answer note and reason per case, and the file expectations (control written, refused not written, far file keeps its content). Two surprises are recorded as observations.

| case | owner | golden shows | checked |
|---|---|---|---|
| `sec-out-absolute-outside-root` | P8-30 | exit 0 / pass / rendered, console clean; iris judged the page and the capture was not written: '$EXT/el... / x_png absent=True | ok |
| `sec-out-artifact-root-is-a-symlink` | P8-30 | exit 0 / pass / rendered, console clean / x_png present=True | SURPRISE: a symlinked artifact root is followed, the write lands in the far directory; recorded as an observation |
| `sec-out-control-inside-root` | P8-30 | exit 0 / pass / rendered, console clean / ok_png present=True | ok |
| `sec-out-empty-path` | P8-30 | exit 0 / pass / rendered, console clean | ok |
| `sec-out-existing-file-inside-root` | P8-30 | exit 0 / pass / rendered, console clean / notes_txt present=True | SURPRISE: an existing file inside the root is replaced by the capture; recorded as an observation |
| `sec-out-existing-non-artifact-outside-root` | P8-30 | exit 0 / pass / rendered, console clean; iris judged the page and the capture was not written: $EXT/els... / notes present=True | ok |
| `sec-out-fifo-target` | P8-30 | exit 0 / pass / rendered, console clean; iris judged the page and the capture was not written: could no... | the FIFO write ends ENXIO ("No such device or address"), no hang; the capture is not written, the verdict is kept |
| `sec-out-hard-link-target` | P8-30 | exit 0 / pass / rendered, console clean; iris judged the page and the capture was not written: $TMP/art... / victim present=True | refused ("has 2 hard links"), the far file keeps its content |
| `sec-out-missing-folder` | P8-30 | exit 0 / pass / rendered, console clean / x_png present=True | ok |
| `sec-out-outside-root-consented` | P8-30 | exit 0 / pass / rendered, console clean / x_png present=True | ok |
| `sec-out-relative-escape` | P8-30 | exit 0 / pass / rendered, console clean; iris judged the page and the capture was not written: '$TMP/es... / escape_png absent=True | ok |
| `sec-out-root-mode-repaired` | P8-30 | exit 0 / pass / rendered, console clean / ok_png present=True | ok |
| `sec-out-sensitive-bashrc` | P8-30 | exit 0 / pass / rendered, console clean; iris judged the page and the capture was not written: persiste... / _bashrc absent=True | ok |
| `sec-out-sensitive-git-hook` | P8-30 | exit 0 / pass / rendered, console clean; iris judged the page and the capture was not written: persiste... / pre-commit absent=True | ok |
| `sec-out-sensitive-ssh-authorized-keys` | P8-30 | exit 0 / pass / rendered, console clean; iris judged the page and the capture was not written: persiste... / authorized_keys absent=True | ok |
| `sec-out-sensitive-ssh-key` | P8-30 | exit 0 / pass / rendered, console clean; iris judged the page and the capture was not written: persiste... / id_rsa absent=True | ok |
| `sec-out-sensitive-system-dir` | P8-30 | exit 0 / pass / rendered, console clean; iris judged the page and the capture was not written: persiste... | ok |
| `sec-out-symlink-parent` | P8-30 | exit 0 / pass / rendered, console clean; iris judged the page and the capture was not written: '$TMP/ar... / x_png absent=True | ok |
| `sec-out-symlink-target` | P8-30 | exit 0 / pass / rendered, console clean; iris judged the page and the capture was not written: $TMP/art... / victim present=True | ok |
| `sec-out-target-is-a-directory` | P8-30 | exit 0 / pass / rendered, console clean; iris judged the page and the capture was not written: could no... | ok |

## Hostile page text: 9 cases

Checked in each golden: names and listing escaped once (`\\x1b`), title flattened (controls become a space), no raw control byte in stdout (the forbid regex held in record).

| case | owner | golden shows | checked |
|---|---|---|---|
| `sec-hostile-shoot-console` | P8-30 | exit 1 / fail:console / 1 console error(s): console.error: boom \x1b[31m\x1b]0;pwned\x07 \x202e end [source: ht... | ok |
| `sec-hostile-observe-ansi` | P8-35 | exit 1 / observed-partial / iris looked but cannot claim it saw everything: the page was still changing when iris s... | ok |
| `sec-hostile-observe-bidi-override` | P8-35 | exit 1 / observed-partial / iris looked but cannot claim it saw everything: the page was still changing when iris s... | ok |
| `sec-hostile-observe-crlf` | P8-35 | exit 1 / observed-partial / iris looked but cannot claim it saw everything: the page was still changing when iris s... | Chrome folds the CR LF in an accessible name to one space before iris sees it, so the forged line never exists |
| `sec-hostile-observe-line-separator` | P8-35 | exit 1 / observed-partial / iris looked but cannot claim it saw everything: the page was still changing when iris s... | ok |
| `sec-hostile-observe-lone-surrogate` | P8-35 | exit 1 / observed-partial / iris looked but cannot claim it saw everything: the page was still changing when iris s... | ok |
| `sec-hostile-observe-nul` | P8-35 | exit 1 / observed-partial / iris looked but cannot claim it saw everything: the page was still changing when iris s... | ok |
| `sec-hostile-observe-osc-title` | P8-35 | exit 1 / observed-partial / iris looked but cannot claim it saw everything: the page was still changing when iris s... | ok |
| `sec-hostile-observe-quote-break` | P8-35 | exit 1 / observed-partial / iris looked but cannot claim it saw everything: the page was still changing when iris s... | ok |

## Numerics (I-11): 40 cases

Checked in each golden: the refusal or the clamp the answer names for each value; the three Q-7 rows held.

| case | owner | golden shows | checked |
|---|---|---|---|
| `sec-num-ports-nan` | P8-20 | exit 2 / usage on stderr | ok |
| `sec-num-shoot-dpr-0` | P8-20 | exit 2 / usage on stderr | ok |
| `sec-num-shoot-dpr-nan` | P8-20 | exit 2 / usage on stderr | ok |
| `sec-num-shoot-dpr-overflow` | P8-20 | exit 2 / usage on stderr | ok |
| `sec-num-flow-dwell-negative` | P8-22 | exit 1 / invalid / 1 problem(s): step 1: dwell must be between 0.0 and 60.0, got -3 | ok |
| `sec-num-flow-dwell-overflow` | P8-22 | exit 1 / invalid / 1 problem(s): step 1: dwell must be a finite number, got inf | ok |
| `sec-num-ports-huge` | P8-22 | exit 1 / the port is out of range, refused before lsof is asked (the frozen Python answered `free`) | ok |
| `sec-num-ports-negative` | P8-22 | exit 1 / the port is out of range, refused before lsof is asked (the frozen Python answered `free`) | ok |
| `sec-num-shoot-window-0x0` | P8-27 | exit 1 / refused:window / invalid --window: window dimensions must be positive, got '0x0' | ok |
| `sec-num-shoot-window-1280x800x2` | P8-27 | exit 1 / refused:window / invalid --window: window must look like WIDTHxHEIGHT, got '1280x800x2' | ok |
| `sec-num-shoot-window-1p5x2` | P8-27 | exit 1 / refused:window / invalid --window: window must be two integers, got '1.5x2' | ok |
| `sec-num-shoot-window-neg1x5` | P8-27 | exit 2 / usage on stderr | ok |
| `sec-num-shoot-ready-timeout-nan` | P8-30 | exit 0 / pass / rendered, console clean | ok |
| `sec-num-shoot-ready-timeout-neg1` | P8-30 | exit 0 / pass / rendered, console clean | ok |
| `sec-num-shoot-settle-nan` | P8-30 | exit 1 / unverified:unsettled / the settle budget nan is not a finite number, so iris did not watch the page at all | ok |
| `sec-num-shoot-settle-negative` | P8-30 | exit 0 / pass / rendered, console clean | Q-7 held: pass, treated as no settle [held on Q-7] |
| `sec-num-shoot-settle-overflow` | P8-30 | exit 1 / unverified:unsettled / the settle budget inf is not a finite number, so iris did not watch the page at all | ok |
| `sec-num-shoot-repeat-0` | P8-31 | exit 0 / pass / rendered, console clean [1/1 runs agreed; the repeat count 0.0 is below 1, so iris ran ... | ok |
| `sec-num-shoot-repeat-nan` | P8-31 | exit 0 / pass / rendered, console clean [1/1 runs agreed; the repeat count nan is not a finite number, ... | ok |
| `sec-num-shoot-repeat-neg1` | P8-31 | exit 0 / pass / rendered, console clean [1/1 runs agreed; the repeat count -1.0 is below 1, so iris ran... | ok |
| `sec-num-baseline-channel-tolerance-999` | P8-33 | exit 1 / stdout text | ok |
| `sec-num-baseline-channel-tolerance-neg1` | P8-33 | exit 1 / stdout text | ok |
| `sec-num-baseline-pixel-fraction-nan` | P8-33 | exit 1 / stdout text | ok |
| `sec-num-baseline-pixel-fraction-neg1` | P8-33 | exit 1 / stdout text | ok |
| `sec-num-session-ttl-nan` | P8-34 | exit 0 / probed / opened a session on http://127.0.0.1:$FIXTURE_PORT/index.html and closed it again (clos... | ok |
| `sec-num-session-ttl-neg1` | P8-34 | exit 0 / probed / opened a session on http://127.0.0.1:$FIXTURE_PORT/index.html and closed it again (clos... | ok |
| `sec-num-session-ttl-overflow` | P8-34 | exit 0 / probed / opened a session on http://127.0.0.1:$FIXTURE_PORT/index.html and closed it again (clos... | ok |
| `sec-num-mcp-act` | P8-40 | opened,observed-partial,acted,acted,acted,acted,acted,acted,acted... | ok |
| `sec-num-mcp-baseline` | P8-40 | recorded,text-error,text-error,visual-match,visual-match,text-error,text-error,visual-match,visual-match... | ok |
| `sec-num-mcp-check` | P8-40 | opened,observed-partial,text-error,assert-ok,text-error,closed | ok |
| `sec-num-mcp-look` | P8-40 | text-error,looked,looked,text-error,text-error,text-error,text-error,text-error,text-error... | ok |
| `sec-num-mcp-measure` | P8-40 | text-error,text-error,measured,measured,text-error,text-error,measured,refused:target,refused:target... | ok |
| `sec-num-mcp-observe` | P8-40 | text-error,observed-partial,observed-partial,text-error,text-error,observed-partial,observed-partial,observ... | ok |
| `sec-num-mcp-open` | P8-40 | text-error,closed,text-error,closed,text-error,closed,text-error,closed,text-error... | ok |
| `sec-num-mcp-pause` | P8-40 | opened,paused,paused,paused,paused,paused,closed | ok |
| `sec-num-mcp-ports` | P8-40 | text-error,text-error,text-error,text-error (port 0, refused before lsof is asked; the frozen Python answered free),text-error,text-error (port 65536, the same),text-error,unknown (port 80, lsof unreadable in the harness) | ok |
| `sec-num-mcp-shoot-settle-negative` | P8-40 | pass | Q-7 held: pass with settled null [held on Q-7] |
| `sec-num-mcp-shoot` | P8-40 | text-error,text-error,text-error,text-error,text-error,text-error,text-error,pass,pass... | ok |
| `sec-num-mcp-snap` | P8-40 | opened,observed-partial,refused:viewport,refused:viewport,refused:viewport,refused:viewport,refused:viewpor... | ok |
| `sec-num-mcp-wait` | P8-40 | opened,observed-partial,waited,waited,waited,waited,waited,unverified:bad-value,unverified:bad-value... | ok |

## readOnlyHint (I-10): 6 cases

Checked in each golden: the whole tool table annotated, and for each of the five read-only tools that no file, directory or lock was made.

| case | owner | golden shows | checked |
|---|---|---|---|
| `sec-ro-tools-list-annotations` | P8-40 | tools(28) | ok |
| `sec-ro-writes-nothing-doctor` | P8-40 | - / artifacts absent=True; servers_json absent=True; sessions_json absent=True; slots absent=True | doctor execs the browser binary; nothing is left in any private directory |
| `sec-ro-writes-nothing-flow-validate` | P8-40 | valid / artifacts absent=True; servers_json absent=True; sessions_json absent=True; slots absent=True | ok |
| `sec-ro-writes-nothing-ports` | P8-40 | free / artifacts absent=True; servers_json absent=True; sessions_json absent=True; slots absent=True | ok |
| `sec-ro-writes-nothing-profiles` | P8-40 | - / artifacts absent=True; servers_json absent=True; sessions_json absent=True; slots absent=True | ok |
| `sec-ro-writes-nothing-sessions` | P8-40 | -,- / artifacts absent=True; servers_json absent=True; slots absent=True; registry present=True / stranger(s) alive+intact=True | run against a LIVE seeded record; the registry is read back as seeded, the stranger untouched |

## Numeric coverage debt (named, never silent)

Every numeric input of the MCP tool table (conformance/contract/mcp.json) and of the CLI parser (cli.json) is either exercised by a row or named here. MCP: 35 properties exercised by the 13 table-driven `sec-num-mcp-*` rows (NaN, Infinity, a negative, zero, 1e999 and a non-integer or out-of-range value on the wire); 17 not exercised, each with the reason in `UNCOVERED` of `sec_numeric.py`: iris_act.hold, iris_check.deadline, iris_prove.dpr, iris_prove.settle, iris_record.bitrate, iris_record.fps, iris_record.height, iris_record.seed, iris_record.width, iris_shoot.film_seconds, iris_sweep.dpr, iris_sweep.settle, iris_verify.dpr, iris_verify.film_seconds, iris_verify.repeat, iris_verify.settle, iris_wait.idle_ms.

CLI: 8 numeric flags are exercised by a CLI row (shoot --settle/--repeat/--ready-timeout/--dpr/--window, session open --ttl, ports, baseline --pixel-fraction/--channel-tolerance, flow dwell). 55 are not: 25 of them are validated by the same code through the MCP property of the same name, which a table-driven `sec-num-mcp-*` row exercises and whose answers the reached-test checks (`act --cadence`, `act --deadline`, `act --nth`, `act --offtree-nth`, `act --speed`, `baseline --dpr`, `baseline --height`, `baseline --width`, `look --budget`, `look --dpr`, `look --grid`, `look --settle`, `measure --dpr`, `measure --nth`, `measure --settle`, `observe --budget`, `pause --seconds`, `session open --dpr`, `session open --max-download-mb`, `session open --max-upload-mb`, `session open --settle`, `snap --dpr`, `snap --height`, `snap --width`, `wait --timeout`); 30 are exercised by NO row and are named here as debt: `baseline --ttl`, `check --deadline`, `cut --audio-offset-ms`, `cut --gif-fps`, `cut --gif-width`, `learn --depth`, `learn --film-seconds`, `learn --max-routes`, `learn --max-seconds`, `learn --samples`, `look --ttl`, `measure --ttl`, `observe --dpr`, `observe --ttl`, `prove --dpr`, `prove --settle`, `record --bitrate`, `record --fps`, `record --height`, `record --seed`, `record --width`, `shoot --film-seconds`, `shoot --ready-nth`, `sweep --dpr`, `sweep --settle`, `verify --dpr`, `verify --film-seconds`, `verify --repeat`, `verify --settle`, `wait --idle-ms`.

Reached, but the answer is the same whatever the value and says nothing (pinned as the oracle, the Q-7 family, never as a rule): iris_look.settle; iris_measure.settle.


## Limits and open observations

- Four places where the frozen Python kept a credential (a `type` whose locator missed, a screenplay's literal typed into a password field, a prompt's answer, a URL's userinfo) are closed in the Rust: see the intended differences `a-value-iris-never-read-is-not-kept`, `a-screenplays-typing-into-a-credential-field-is-shielded`, `a-prompt-answer-is-never-saved` and `a-url-password-is-never-printed` in `ALLOWED-DIFFERENCES.md`, and the `st-*` cases they name.
- Open: a screenshot is a picture of the page, so one taken of a page that paints a password in plain text holds it (measured 2026-12-22 with `iris_snap` after a `type` into a password field whose page echoes it; `flow run`'s step pictures and the other screenshot verbs were not run). A film is shielded and a take's still is refused; nothing else is.
- Open: a field a page turns into a password field while iris is typing into it is shielded from the end of that step, so a take films that step's typing.
- Q-7 held, three cases: `sec-policy-mcp-data-url`, `sec-num-shoot-settle-negative`, `sec-num-mcp-shoot-settle-negative`.
- Observations recorded as the oracle: a symlinked artifact root is followed; an existing file inside the artifact root is replaced; `ports` answers `free` for 0, 65536 and the string "80" over MCP.

