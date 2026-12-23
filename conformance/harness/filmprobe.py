"""P8-09: decode a film with an ffmpeg that is NOT iris's, and count the pixels of a planted colour.

A credential must never reach a pixel (SPEC I-5). The only honest proof is to decode the frames of the film the way a
viewer would and look: a black-on-black field that turns a planted colour when the page shows it, and a count of that
colour in every frame. A zero count proves nothing unless the decoder is shown to see the colour, so a case can ask for
a colour `present` (a control: a value typed into a field that is not a credential, which MUST show) as well as `absent`.

ffmpeg is DETECTED, never required by iris. A case that needs it says `needs: ["ffmpeg"]`; one that finds none fails with
a named reason (`no-ffmpeg`), it is never skipped into a pass. The harness imports nothing from `iris/` (D-7). Pure
stdlib: the count is a bit-count over three byte-translated channel planes, not a pixel loop.
"""
import math
import os
import re
import shutil
import subprocess

W, H = 384, 240
FPS = 10


def ffmpeg_path():
    """The box's ffmpeg: PATH, else `~/.local/bin`. None when there is none."""
    found = shutil.which("ffmpeg")
    if found:
        return found
    local = os.path.expanduser("~/.local/bin/ffmpeg")
    return local if os.access(local, os.X_OK) else None


def frames_of(path, ffmpeg=None):
    """The film resampled to FPS and scaled to W x H as raw RGB24 frames, or None when ffmpeg is absent or failed.
    `flags=area` keeps a thin glyph visible as a few tinted pixels instead of dropping it."""
    ff = ffmpeg or ffmpeg_path()
    if not ff:
        return None
    try:
        proc = subprocess.run([ff, "-v", "error", "-i", path, "-vf", "fps=%d,scale=%d:%d:flags=area" % (FPS, W, H),
                               "-f", "rawvideo", "-pix_fmt", "rgb24", "-"], capture_output=True, timeout=240)
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    n = W * H * 3
    data = proc.stdout
    return [data[i:i + n] for i in range(0, len(data) - n + 1, n)]


def _plane_mask(plane, centre, tol):
    table = bytes(1 if abs(v - centre) <= tol else 0 for v in range(256))
    return int.from_bytes(plane.translate(table), "big")


def count_near(frame, rgb, tol):
    """How many pixels of one RGB24 frame are within `tol` per channel of `rgb` (a (r, g, b) tuple)."""
    r, g, b = frame[0::3], frame[1::3], frame[2::3]
    hit = _plane_mask(r, rgb[0], tol) & _plane_mask(g, rgb[1], tol) & _plane_mask(b, rgb[2], tol)
    return bin(hit).count("1")


def hex_rgb(text):
    return (int(text[1:3], 16), int(text[3:5], 16), int(text[5:7], 16))


def source_times(path, ffmpeg=None):
    """The presentation time of every frame the film itself carries (before the resample to FPS), read with `showinfo`, or None
    when ffmpeg is absent or failed. This is the film's OWN frame interval, measured: a decoded frame at t shows the last picture
    the compositor painted at or before it, so how late a picture reached the film after an event is the gap to the next one."""
    ff = ffmpeg or ffmpeg_path()
    if not ff:
        return None
    try:
        proc = subprocess.run([ff, "-v", "info", "-i", path, "-fps_mode", "passthrough", "-vf", "showinfo", "-f", "null", "-"],
                              capture_output=True, timeout=240)
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    times = [float(m) for m in re.findall(rb"pts_time:(-?[0-9.]+)", proc.stderr)]
    return sorted(times) if times else None


def _num(x):
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)


def window_spans(doc, window):
    """The `(t0, t1)` spans a window names in a take's sidecar (`doc`, the parsed JSON): the rows of `timeline.<from>` (`film_gaps` rows
    carry `t0` and `t1`, `steps` rows `start` and `end`) whose keys equal every pair of `where`. `[]` when the sidecar is unread or
    holds no such row: a window with no span checks nothing and the comparator names it."""
    rows = ((doc or {}).get("timeline") or {}).get(window["from"]) if isinstance(doc, dict) else None
    if not isinstance(rows, list):
        return []
    a, b = ("t0", "t1") if window["from"] == "film_gaps" else ("start", "end")
    out = []
    for r in rows:
        if isinstance(r, dict) and all(r.get(k) == v for k, v in window["where"].items()) and _num(r.get(a)) and _num(r.get(b)) and r[a] <= r[b]:
            out.append((float(r[a]), float(r[b])))
    return out


def window_frames(spans, inset, n):
    """`(inside, outside)`: the indices of the `n` decoded frames (frame i is at i / FPS) that lie inside a span with `inset` seconds
    taken off BOTH ends (the tolerance: a frame near an edge can still hold the picture from before the shield rose, or the first
    one after it came down), and the indices clear of every span entirely (the frames that prove the window is not the whole film)."""
    inside = [i for i in range(n) if any(a + inset <= i / FPS <= b - inset for a, b in spans)]
    outside = [i for i in range(n) if not any(a <= i / FPS <= b for a, b in spans)]
    return inside, outside


def edge_delay(spans, source):
    """The most a span's start edge waited for the film to carry a picture: for each span, the time from its start to the first frame the
    film itself holds at or after it (the card the shield draws is painted the moment it rises). None when there is no span or no source."""
    if not spans or not source:
        return None
    worst = 0.0
    for a, _b in spans:
        later = [t for t in source if t >= a]
        worst = max(worst, (later[0] - a) if later else math.inf)
    return worst


def _window_record(win, doc, nframes, source):
    spans = window_spans(doc, win)
    inside, outside = window_frames(spans, win["inset_s"], nframes)
    delay = edge_delay([s for s in spans if s[1] - s[0] > 2 * win["inset_s"]], source)      # a span the inset swallows has no frame to be late for
    rec = {"read": bool(spans), "frames_in": len(inside) >= win["min_frames"], "frames_out": len(outside) >= win["outside_min"],
           "covered": delay is not None and delay + 1.0 / FPS <= win["inset_s"]}
    return rec, set(inside)


def probe(path, item, sidecars=None):
    """The record of a `film` file item: `{"decoded", "frames", "colours": {name: {...}}, "windows": {name: {...}}}`.

    A colour asked `absent` records `frames_with` (how many frames carried at least `min_pixels` of it), which must be
    0; a colour asked `present` records `met` (at least `min_frames` frames did). `peak` (the most pixels any frame
    held) is kept out of the golden on purpose: a count of antialiased pixels is Chrome's, not iris's.

    A colour with `within` is counted over the frames of that window only (P8-46): `windows` names spans of the take's own
    sidecar (`sidecars[name]`, its parsed JSON), and the colour is `absent` from every frame inside them, or `every` frame
    inside them carries it (`all`). The window's record holds only booleans, so a count that moves run to run never reaches a
    golden: `read` (the sidecar names a span), `frames_in` (the window holds at least `min_frames` frames), `frames_out` (at
    least `outside_min` frames lie clear of every span: the window is not the whole film) and `covered` (the film's own first
    picture after each span's start came within the inset less one decoded frame: the tolerance covers the measured interval)."""
    frames = frames_of(path)
    if frames is None:
        return {"decoded": False, "frames": None, "colours": {}}, {}
    rec = {"decoded": True, "frames": len(frames), "colours": {}}
    peaks = {}
    inside = {}
    if item.get("windows"):
        source = source_times(path)
        rec["windows"] = {}
        for win in item["windows"]:
            doc = (sidecars or {}).get(win["name"])
            rec["windows"][win["name"]], inside[win["name"]] = _window_record(win, doc, len(frames), source)
    for c in item["colours"]:
        rgb, tol, floor = hex_rgb(c["colour"]), c["tolerance"], c.get("min_pixels", 3)
        counts = [count_near(f, rgb, tol) for f in frames]
        if c.get("within"):
            counted = sorted(inside[c["within"]])
            with_it = sum(1 for i in counted if counts[i] >= floor)
            peaks[c["name"]] = max((counts[i] for i in counted), default=0)
            if c["expect"] == "absent":
                rec["colours"][c["name"]] = {"expect": "absent", "within": c["within"], "frames_with": with_it}
            else:
                rec["colours"][c["name"]] = {"expect": "every", "within": c["within"], "all": bool(counted) and with_it == len(counted)}
            continue
        with_it = sum(1 for n in counts if n >= floor)
        peaks[c["name"]] = max(counts) if counts else 0
        if c["expect"] == "absent":
            rec["colours"][c["name"]] = {"expect": "absent", "frames_with": with_it}
        else:
            rec["colours"][c["name"]] = {"expect": "present", "met": with_it >= c.get("min_frames", 1)}
    return rec, peaks
