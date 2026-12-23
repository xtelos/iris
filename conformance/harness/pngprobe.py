"""P8-07: read a PNG's properties, never its bytes (SPEC D-4 "by property, not by byte").

A PNG comes from Chrome, so its bytes differ between builds and GL stacks. What a case may compare is a planted
colour: the most frequent pixel. This reads 8-bit grey, RGB and RGBA, not interlaced, which is what Chrome writes;
anything else is reported as `decoded: false` (never a guess at a colour).
"""
import collections
import struct
import zlib

SIGNATURE = b"\x89PNG\r\n\x1a\n"
_CHANNELS = {0: 1, 2: 3, 4: 2, 6: 4}


def _chunks(data):
    pos = 8
    while pos + 8 <= len(data):
        length, kind = struct.unpack(">I4s", data[pos:pos + 8])
        yield kind, data[pos + 8:pos + 8 + length]
        pos += 12 + length


def probe(data):
    """`{"png": bool, "width", "height", "decoded": bool, "dominant": "#rrggbb"|None}`."""
    out = {"png": False, "width": None, "height": None, "decoded": False, "dominant": None}
    if not data.startswith(SIGNATURE):
        return out
    out["png"] = True
    header, idat = None, []
    for kind, body in _chunks(data):
        if kind == b"IHDR" and len(body) >= 13:
            header = struct.unpack(">IIBBBBB", body[:13])
        elif kind == b"IDAT":
            idat.append(body)
    if header is None:
        return out
    width, height, depth, ctype, _comp, _filt, interlace = header
    out["width"], out["height"] = width, height
    if depth != 8 or ctype not in _CHANNELS or interlace != 0 or width * height > 4_000_000:
        return out
    try:
        raw = zlib.decompress(b"".join(idat))
    except zlib.error:
        return out
    bpp = _CHANNELS[ctype]
    stride = width * bpp
    if len(raw) != height * (stride + 1):
        return out
    prev = bytearray(stride)
    counts = collections.Counter()
    for y in range(height):
        base = y * (stride + 1)
        ftype = raw[base]
        line = bytearray(raw[base + 1:base + 1 + stride])
        if ftype == 1:
            for i in range(bpp, stride):
                line[i] = (line[i] + line[i - bpp]) & 255
        elif ftype == 2:
            for i in range(stride):
                line[i] = (line[i] + prev[i]) & 255
        elif ftype == 3:
            for i in range(stride):
                left = line[i - bpp] if i >= bpp else 0
                line[i] = (line[i] + ((left + prev[i]) >> 1)) & 255
        elif ftype == 4:
            for i in range(stride):
                a = line[i - bpp] if i >= bpp else 0
                b = prev[i]
                c = prev[i - bpp] if i >= bpp else 0
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pred = a if pa <= pb and pa <= pc else (b if pb <= pc else c)
                line[i] = (line[i] + pred) & 255
        elif ftype != 0:
            return out
        for x in range(0, stride, bpp):
            counts[bytes(line[x:x + bpp])] += 1
        prev = line
    top = counts.most_common(1)[0][0]
    if ctype in (0, 4):
        r = g = b = top[0]
    else:
        r, g, b = top[0], top[1], top[2]
    out["decoded"] = True
    out["dominant"] = "#%02x%02x%02x" % (r, g, b)
    return out


def make_png(width, height, rgb):
    """A solid-colour 8-bit RGB PNG, for tests that plant a colour."""
    row = b"\x00" + bytes(rgb) * width

    def chunk(kind, body):
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body) & 0xffffffff)
    return (SIGNATURE + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(row * height)) + chunk(b"IEND", b""))
