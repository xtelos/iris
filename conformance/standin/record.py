"""P8-11: record the real browser's CDP exchange for ONE stand-in case, and write its transcript.

    python3 -m conformance.standin.record <case file> [--force]

Runs the case's own `argv` (and fixture, state and env) once against the frozen `bin/iris`, with the stand-in sitting between
iris and the box's real chrome-headless-shell (`$IRIS_CHROME` or the default install), on the same pipe iris always uses: no
debugging port is opened (SPEC C-8). Every message is written down, and `build_transcript` turns it into
`conformance/standin/transcripts/<stand_in.transcript>`. The case's `fault` is applied at record time only for
`swallowed-override` (the real browser is never told the override); every other fault is applied by the replay.

The transcript is data the replay and the golden both depend on: `case_sha256` includes it, so re-recording one is a stale
golden until the case is re-recorded and its diff read. A transcript is recorded from a run that must have ENDED CLEAN (the real
browser answered every question the case's iris asked), so a case whose point is that the browser dies is recorded from the
healthy run of the same verb and the fault is applied at replay.
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile

from conformance.harness import execute
from conformance.harness import schema
from conformance.standin import chrome_standin as standin


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python3 -m conformance.standin.record")
    ap.add_argument("case")
    ap.add_argument("--force", action="store_true", help="overwrite a transcript that exists")
    args = ap.parse_args(argv)
    real = execute.real_chrome()
    if not real:
        print("no real chrome-headless-shell on this box: a transcript is recorded from the real browser, never invented")
        return 1
    standin.RECORDING = True
    try:
        case = schema.load_case_file(args.case)
    except schema.CaseRefused as exc:
        print("REFUSED %s" % exc)
        return 1
    finally:
        standin.RECORDING = False
    si = case["stand_in"]
    name = si["transcript"]
    dest = standin.transcript_path(name)
    if os.path.exists(dest) and not args.force:
        print("%s exists (use --force to record it again)" % name)
        return 1
    fd, raw = tempfile.mkstemp(prefix="standin-raw-", suffix=".jsonl", dir=execute.private_base())
    os.close(fd)
    try:
        run = execute.run_case(case, execute.DEFAULT_BIN, keep=True, record_to=raw)
        root = run.get("root")
        try:
            if run["failure"]:
                print("the recorded run failed: %s: %s" % (run["failure"]["code"], run["failure"]["detail"]))
                return 1
            rows_raw = [json.loads(ln) for ln in open(raw, encoding="utf-8") if ln.strip()]
            if not rows_raw:
                print("the stand-in wrote no message: iris never spoke CDP to it, so there is nothing to record")
                return 1
            version = subprocess.run([real, "--version"], capture_output=True, text=True, timeout=30).stdout.strip()
            port = None
            for row in rows_raw:
                msg = row["msg"]
                if row["dir"] == "send" and msg.get("method") == "Page.navigate":
                    import re
                    m = re.search(r"(?:127\.0\.0\.1|localhost):(\d+)", (msg.get("params") or {}).get("url", ""))
                    if m:
                        port = int(m.group(1))
                        break
            rows = standin.build_transcript(raw, {
                "fixture_port": port, "chrome_version": version, "fault_at_record": si["fault"] if si["fault"] == "swallowed-override" else None,
                "recorded_for": case["id"], "argv": case["argv"], "exit": run["observed"]["exit"],
                "note": "recorded from the real chrome-headless-shell over the pipe (no debugging port); replayed by the stand-in"})
            standin.write_transcript(rows, dest)
            sent = sum(1 for r in rows[1:])
            print("recorded %s: %d answered request(s), fixture port %s, exit %s, %s" % (name, sent, port, run["observed"]["exit"], version))
        finally:
            if root:
                import shutil
                shutil.rmtree(root, ignore_errors=True)
    finally:
        try:
            os.unlink(raw)
        except OSError:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
