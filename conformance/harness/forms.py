"""P8-07: every spelling of a secret a formatter writes, and a scan of RAW BYTES for them.

The harness imports nothing from `iris/` (D-7), so this is its own implementation of the family `iris/withhold.forms`
covers: the raw text, its `repr` and `ascii` escapes, JSON escapes (ASCII-escaped and literal UTF-8, `\\uXXXX` in both
hex cases), percent-encodings (`quote`, `quote_plus`, form-urlencoded, `encodeURIComponent`, `encodeURI`), HTML escapes,
`unicode_escape`, HTML numeric entities, Rust's `{:?}` and `\\u{..}` escapes, iris's own three escapers
(`text.printable`, `text.listing`, `text.flat`, reimplemented here from `iris/text.py`: `flat` turns controls into a space and
collapses whitespace, so a secret with a TAB in it is written with a space), two derivation layers deep, and each of them
case-folded.

Beyond the escape table, `hits` also looks for the spellings a formatter does not write but a leak does (F1 of the P8-09 audit): base64, base32 and hex at every
alignment, a gzip/zip/bzip2/xz/zlib stream's content, the secret with whitespace, ANSI and zero-width characters removed (one character per
line, wrapped, split by an escape), a 12-character prefix or suffix (a truncated log line), the secret reversed, UTF-16, and the
single-character quoted values of a key-event log in order.

`hits(forbid, data)` scans the BYTES a binary wrote, never a parsed or re-serialised copy: a duplicate JSON key that
`json.loads` collapses, a literal non-ASCII secret that `json.dumps` would re-escape, and a `"` or `\\` that a different
serialiser spells differently are all still in the bytes. Pure stdlib.
"""
import base64
import bz2
import gzip
import html
import io
import json
import lzma
import re
import urllib.parse
import zipfile
import zlib

_DEPTH = 2


def _form_urlencoded(s):
    out = []
    for byte in s.encode("utf-8"):
        ch = chr(byte)
        if byte < 128 and (ch.isalnum() or ch in "*-._"):
            out.append(ch)
        elif ch == " ":
            out.append("+")
        else:
            out.append("%%%02X" % byte)
    return "".join(out)


def _u_escapes(s, upper):
    out = []
    for ch in s:
        cp = ord(ch)
        if cp < 0x10000:
            out.append("\\u%04X" % cp if upper else "\\u%04x" % cp)
        else:
            cp -= 0x10000
            hi, lo = 0xD800 + (cp >> 10), 0xDC00 + (cp & 0x3FF)
            out.append(("\\u%04X\\u%04X" if upper else "\\u%04x\\u%04x") % (hi, lo))
    return "".join(out)


# iris/text.py, reimplemented (the harness imports nothing from iris): the escapers a page's text goes through
# before it is stored or printed, which a Rust port must reproduce byte for byte.
_NAMED = {"\n": "\\n", "\r": "\\r", "\t": "\\t"}
_LISTING = {i: "\\x%02x" % i for i in range(0x20)}
_LISTING.update({0x09: "\\t", 0x0a: "\\n", 0x0d: "\\r", 0x7f: "\\x7f", 0x85: "\\x85", 0x2028: "\\u2028", 0x2029: "\\u2029"})
_FLAT_CONTROL = set(range(0x20)) | {0x7F, 0x85, 0x2028, 0x2029}


def _rest(out):
    return "".join(ch if ch.isprintable() else "\\x%02x" % ord(ch) for ch in out)


def _text_printable(s):
    return "".join(ch if ch.isprintable() else _NAMED.get(ch, "\\x%02x" % ord(ch)) for ch in s)


def _text_listing(s):
    return _rest(s.translate(_LISTING))


def _text_flat(s):
    """Controls to a space, whitespace collapsed: the secret `pass<TAB>word` is written `pass word`."""
    out = "".join(" " if ord(ch) in _FLAT_CONTROL else ch for ch in s)
    return _rest(" ".join(out.split()))


_RUST_NAMED = {"\t": "\\t", "\r": "\\r", "\n": "\\n", "\\": "\\\\", '"': '\\"', "'": "\\'", "\0": "\\0"}


def _rust_debug(s):
    """Rust's `{:?}` / `escape_debug` for a str: named escapes, and `\\u{hex}` for what is not printable."""
    return "".join(_RUST_NAMED.get(ch) or (ch if ch.isprintable() else "\\u{%x}" % ord(ch)) for ch in s)


def _rust_non_ascii(s):
    return "".join("\\u{%x}" % ord(ch) if ord(ch) > 126 or ord(ch) < 32 else ch for ch in s)


def _rust_every(s):
    return "".join("\\u{%x}" % ord(ch) for ch in s)


def _html_numeric(s, hexa, every):
    return "".join((("&#x%x;" if hexa else "&#%d;") % ord(ch)) if (every or ord(ch) > 126 or ord(ch) < 32) else ch for ch in s)


def _encoders():
    return (
        lambda s: repr(s)[1:-1],
        lambda s: s.replace("\\", "\\\\").replace("'", "\\'"),
        lambda s: ascii(s)[1:-1],
        lambda s: json.dumps(s)[1:-1],
        lambda s: json.dumps(s, ensure_ascii=False)[1:-1],
        lambda s: re.sub(r"\\u([0-9a-f]{4})", lambda m: "\\u" + m.group(1).upper(), json.dumps(s)[1:-1]),
        lambda s: _u_escapes(s, False),
        lambda s: _u_escapes(s, True),
        lambda s: urllib.parse.quote(s, safe=""),
        urllib.parse.quote_plus,
        _form_urlencoded,
        lambda s: urllib.parse.quote(s, safe="-_.!~*'()"),
        lambda s: urllib.parse.quote(s, safe="-_.!~*'();,/?:@&=+$#"),
        html.escape,
        lambda s: html.escape(s, quote=False),
        lambda s: s.encode("unicode_escape").decode("ascii"),
        lambda s: s.encode("unicode_escape").decode("ascii").replace("\\", "\\\\"),        _text_printable,
        _text_listing,
        _text_flat,
        _rust_debug,
        _rust_non_ascii,
        _rust_every,
        lambda s: _html_numeric(s, False, False),
        lambda s: _html_numeric(s, True, False),
        lambda s: _html_numeric(s, False, True),
        lambda s: _html_numeric(s, True, True),
    )


def forms(secret, depth=_DEPTH):
    """The secret and every spelling of it, longest first. Never raises."""
    if not isinstance(secret, str) or not secret:
        return []
    seen, layer = {secret}, {secret}
    for _ in range(depth):
        nxt = set()
        for s in layer:
            for enc in _encoders():
                try:
                    out = enc(s)
                except Exception:   # an unencodable form is a form we cannot derive
                    continue
                if out and out not in seen:
                    nxt.add(out)
        seen |= nxt
        layer = nxt
    return sorted(seen, key=lambda f: (-len(f), f))


def patterns(forbid):
    """Compile a case's `forbid` list (strings and `{regex}`) into [(index, matcher)]: a string matcher is a list of
    all its forms; a regex matcher is the compiled regex (applied to the text and its case-fold)."""
    out = []
    for i, f in enumerate(forbid):
        if isinstance(f, str):
            fs = forms(f)
            out.append((i, "forms", fs, [x.casefold() for x in fs]))
        else:
            out.append((i, "regex", re.compile(f["regex"]), re.compile(f["regex"], re.I)))
    return out


#: The shortest prefix or suffix of a secret that counts as the secret. A secret here is a unique random token (`fk<6 hex>-<6 hex>-pw...`),
#: so twelve of its characters in order cannot be text any other part of a case wrote; a door that cuts a credential at N
#: characters (a log line, a truncated sidecar, "typed fkab12cd-34ef..." ) still leaks it.
MIN_PART = 12

_ANSI = re.compile(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?|[@-Z\\-_])")
_INVISIBLE = re.compile(r"[\s\x00-\x1f\x7f\u200b-\u200f\u2028\u2029\u202a-\u202e\u2060\ufeff]+")
_SINGLE = re.compile(r"""(["'])(\\.|[^"'\\])\1""")


def squash(text):
    """Text with ANSI sequences, whitespace, control characters and zero-width characters removed: a secret written one
    character per line, wrapped, or split by an escape sequence is the secret again."""
    return _INVISIBLE.sub("", _ANSI.sub("", text))


def _collapse(text):
    """`text` with every run of one repeated character cut to one: `ffkkee` and `fke` are the same."""
    return re.sub(r"(.)\1+", r"\1", text, flags=re.S)


def _records(text):
    """For JSON text (one value, or one per line), a list per record of its single-character string values in order, so a
    trace that writes a character as several fields of one record is joined record by record. Anything that does not parse is
    not a record."""
    out, docs = [], []
    try:
        docs.append(json.loads(text))
    except ValueError:
        for line in text.splitlines():
            line = line.strip()
            if line[:1] in ("{", "["):
                try:
                    docs.append(json.loads(line))
                except ValueError:
                    pass

    def walk(node, acc):
        if isinstance(node, str):
            if len(node) == 1:
                acc.append(node)
        elif isinstance(node, dict):
            for v in node.values():
                walk(v, acc)
        elif isinstance(node, list):
            for v in node:
                walk(v, acc)
    for doc in docs[:200000]:
        acc = []
        walk(doc, acc)
        if acc:
            out.append(acc)
    # the sliding join: consecutive records' values in one run, so a character spread over records still reads in order
    flat = [c for rec in out for c in rec]
    return [flat] if flat else []


def _sliced(raw, encode, bits, period):
    """The characters of `encode(raw)` that do not depend on what comes before or after it: a secret inside a bigger
    base64 or base32 text is encoded at one of `period` alignments, and only its inner characters are the same at all of them."""
    out = set()
    for k in range(period):
        enc = encode(b"\0" * k + raw).decode("ascii").rstrip("=")
        lo, hi = -(-8 * k // bits), (8 * (k + len(raw))) // bits
        if hi - lo >= 4:
            out.add(enc[lo:hi])
    return out


def encoded_forms(secret):
    """Binary-to-text spellings of the secret at every alignment: base64 (standard and URL-safe), base32 (either case), hex."""
    raw = secret.encode("utf-8")
    out = set()
    out |= _sliced(raw, base64.b64encode, 6, 3)
    out |= _sliced(raw, base64.urlsafe_b64encode, 6, 3)
    out |= _sliced(raw, base64.b32encode, 5, 5)
    out |= {f.lower() for f in _sliced(raw, base64.b32encode, 5, 5)}
    out |= {raw.hex(), raw.hex().upper()}
    return out


def parts_of(secret):
    """Its long prefix and long suffix (a truncated spelling), each at least MIN_PART characters; none for a short secret."""
    if len(secret) <= MIN_PART:
        return []
    return [secret[:MIN_PART], secret[-MIN_PART:]]


def unpack(data, depth=2):
    """`data` and, for a gzip, zip, bzip2, xz or zlib stream, what it holds (to `depth` layers): a secret in a compressed
    log is as written as one in a plain one. Never raises; a stream that does not decompress is only itself."""
    out = [data]
    if depth <= 0 or not isinstance(data, bytes) or len(data) < 6:
        return out
    inner = []
    try:
        if data[:2] == b"\x1f\x8b":
            inner.append(gzip.decompress(data))
        elif data[:4] == b"PK\x03\x04":
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                inner += [zf.read(n) for n in zf.namelist()]
        elif data[:3] == b"BZh":
            inner.append(bz2.decompress(data))
        elif data[:6] == b"\xfd7zXZ\x00":
            inner.append(lzma.decompress(data))
        elif data[:1] == b"\x78" and data[1:2] in (b"\x01", b"\x5e", b"\x9c", b"\xda"):
            inner.append(zlib.decompress(data))
    except Exception:       # noqa: BLE001 - not a stream we can open is only its own bytes
        return out
    for blob in inner[:64]:
        out += unpack(blob[:64 * 1024 * 1024], depth - 1)
    return out


def _deep_hit(secret, data):
    """Spellings the escape table does not write: encoded, decompressed, split, truncated, reversed, one character per record,
    UTF-16. `data` is bytes."""
    for blob in unpack(data):
        if secret.encode("utf-16-le") in blob or secret.encode("utf-16-be") in blob:
            return True
        text = _text(blob)
        folded = text.casefold()
        for form in encoded_forms(secret):
            if form in text or form.casefold() in folded:
                return True
        for part in parts_of(secret) + [secret[::-1]]:
            if part in text or part.casefold() in folded:
                return True
        flat, want = squash(text), squash(secret)
        if want == secret and (want in flat or want.casefold() in flat.casefold()):      # a secret that holds whitespace has its own forms
            return True
        stream = "".join(m.group(2) for m in _SINGLE.finditer(text))
        if secret in stream or secret.casefold() in stream.casefold():
            return True
        # a CDP trace of the typing writes each character as FOUR one-character values (a keyDown's key, text and unmodifiedText,
        # then the keyUp's key): collapse every run of one character in the stream and in the secret, so 1, 2 or 4 copies match
        short, want = _collapse(stream), _collapse(secret)
        if len(want) >= MIN_PART - 2 and (want in short or want.casefold() in short.casefold()):
            return True
        for record in _records(text):
            joined = _collapse("".join(record))
            if len(want) >= MIN_PART - 2 and (want in joined or want.casefold() in joined.casefold()):
                return True
    return False


def _text(data):
    if isinstance(data, bytes):
        return data.decode("utf-8", "surrogateescape")
    return str(data)


def hits(forbid, data):
    """Indexes of `forbid` entries that appear in `data` (bytes or str), in any escaped form, case-folded too."""
    text = _text(data)
    folded = text.casefold()
    raw = data if isinstance(data, bytes) else str(data).encode("utf-8", "surrogateescape")
    found = []
    for i, kind, a, b in patterns(forbid):
        if kind == "forms":
            if any(f in text for f in a) or any(f in folded for f in b) or _deep_hit(forbid[i], raw):
                found.append(i)
        elif a.search(text) or b.search(text):
            found.append(i)
    return found


def contains(forbid, value):
    """Is any forbid entry in `value` (any type; a non-string is looked at as str(value) and as JSON)?"""
    if not forbid:
        return False
    texts = [value if isinstance(value, str) else str(value)]
    if not isinstance(value, str):
        try:
            texts.append(json.dumps(value, default=str))
        except (TypeError, ValueError):
            pass
    return any(hits(forbid, t) for t in texts)
