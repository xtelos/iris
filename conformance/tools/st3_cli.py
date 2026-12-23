"""P8-12 batch 3, group E: more states a CLI call reaches with no browser, by a seeded or hostile filesystem (a registry that will not parse, a repo checkout
that holds no `npm`, a program that is not executable, a directory iris cannot write into). Written by `gen_state_cases.py` (`build()` here).
"""
import gen_security_cases as gsc
from gen_security_cases import ENV_NB
import neutral
from st_cli import IDENT, STUB_PATH, stub


def build():
    gsc.cli("st-cli-down-over-an-unreadable-server-state", "P8-32", ["down", "demo", "--json"],
            "`iris down` with a server state file that does not parse: `state-unreadable`, never `not-recorded` (the file that would know cannot be read, so iris will not say it never started the server)",
            "serve", state=neutral.with_local({"files": {"$IRIS_STATE": "this is not json {"}}))
    gsc.cli("st-cli-serve-a-wrapper-that-cannot-start", "P8-32", ["serve", "demo-serve", "--json"],
            "`iris serve` of a profile whose start command (`npm run dev`) runs in a checkout seeded under HOME where the box has no `npm` (the harness PATH holds python3 only): the shell exits 127 "
            "before the port answers, `start-failed`, and nothing is left recorded", "serve", state=neutral.with_serve({"dirs": ["$HOME/demo-serve"]}), timeout_s=60)
    gsc.cli("st-cli-doctor-media-ffmpeg-not-a-program", "P8-48", ["doctor", "--media", "--json"],
            "`IRIS_FFMPEG` names an executable file the kernel cannot run (no interpreter line, not a binary): the probe's own spawn fails (the internal word `spawn-failed` is only in the reason) "
            "and doctor reads `will-not-run`, never `absent`", "doctor-media",
            env=dict(ENV_NB, IRIS_FFMPEG=STUB_PATH), state={"files": {STUB_PATH: "this is text, not a program\n"}, "modes": {STUB_PATH: "755"}}, expect=IDENT)
    gsc.cli("st-cli-doctor-media-no-scratch-directory", "P8-48", ["doctor", "--media", "--json"],
            "`IRIS_FFMPEG` names a working stub but the private temp directory cannot be written (mode 500): iris cannot make the directory it probes in, so doctor reads `unprobed`, never a guess "
            "about the ffmpeg", "doctor-media", env=dict(ENV_NB, IRIS_FFMPEG=STUB_PATH),
            state={"files": {STUB_PATH: stub("ok")}, "modes": {STUB_PATH: "755", "$TMP/tmp": "500"}, "dirs": ["$TMP/tmp"]}, expect=IDENT)
