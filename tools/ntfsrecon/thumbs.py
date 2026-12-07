"""Pull the small pictures out of Windows thumbnail caches (thumbcache_*.db, Thumbs.db, iconcache_*.db).

Explorer keeps reduced copies (up to 96/256/1024/2560 px) of the pictures it has shown. When the original photo
was overwritten, its thumbnail may still live in an old cache file. This scans a cache file for complete
JPEG / PNG / BMP images (they are stored back to back inside CMMM entries) and writes each one out.
Read-only on the source; never changes the recovered files.

    python -m ntfsrecon thumbs <cache file or folder> <output folder>
"""
from __future__ import annotations

import os
import struct

from .i18n import L

JPEG_SOI, JPEG_EOI = b"\xff\xd8\xff", b"\xff\xd9"
PNG_SIG, PNG_END = b"\x89PNG\r\n\x1a\n", b"IEND\xaeB`\x82"
MIN_BYTES = 200
MAX_BYTES = 32 << 20


def _jpegs(b: bytes):
    i = b.find(JPEG_SOI)
    while i != -1:
        if len(b) > i + 3 and b[i + 3] >= 0xC0:                # a marker must follow SOI
            j = b.find(JPEG_EOI, i + 4)
            if j != -1 and MIN_BYTES <= j + 2 - i <= MAX_BYTES:
                yield i, b[i:j + 2]
                i = b.find(JPEG_SOI, j + 2)
                continue
        i = b.find(JPEG_SOI, i + 3)


def _pngs(b: bytes):
    i = b.find(PNG_SIG)
    while i != -1:
        j = b.find(PNG_END, i + 8)
        if j != -1 and MIN_BYTES <= j + 8 - i <= MAX_BYTES:
            yield i, b[i:j + 8]
            i = b.find(PNG_SIG, j + 8)
        else:
            i = b.find(PNG_SIG, i + 8)


def _bmps(b: bytes):
    i = b.find(b"BM")
    while i != -1:
        if i + 54 <= len(b):
            size = struct.unpack_from("<I", b, i + 2)[0]
            dib = struct.unpack_from("<I", b, i + 14)[0]
            w, h = struct.unpack_from("<ii", b, i + 18)
            if dib in (40, 108, 124) and 0 < w <= 4096 and 0 < abs(h) <= 4096 and \
                    MIN_BYTES <= size <= MAX_BYTES and i + size <= len(b):
                yield i, b[i:i + size]
                i = b.find(b"BM", i + size)
                continue
        i = b.find(b"BM", i + 2)


def extract_file(path: str, out_dir: str) -> dict:
    with open(path, "rb") as f:
        data = f.read()
    base = os.path.splitext(os.path.basename(path))[0]
    counts = {"jpg": 0, "png": 0, "bmp": 0, "zero": 0}
    seen = set()
    for ext, gen in (("jpg", _jpegs), ("png", _pngs), ("bmp", _bmps)):
        for off, blob in gen(data):
            if not blob.strip(b"\0"):
                counts["zero"] += 1
                continue
            h = hash(blob)
            if h in seen:
                continue
            seen.add(h)
            os.makedirs(out_dir, exist_ok=True)
            with open(os.path.join(out_dir, f"{base}_{off:010d}.{ext}"), "xb") as o:
                o.write(blob)
            counts[ext] += 1
    return counts


def extract(src: str, out_dir: str, log=print) -> dict:
    names = ("thumbcache", "iconcache", "thumbs.db")
    files = []
    if os.path.isdir(src):
        for dp, _dn, fns in os.walk(src):
            files += [os.path.join(dp, fn) for fn in fns if fn.lower().startswith(names)]
    else:
        files = [src]
    total = {}
    for p in sorted(files):
        sub = os.path.join(out_dir, os.path.basename(os.path.dirname(p)) + "__" + os.path.basename(p))
        try:
            c = extract_file(p, sub)
        except OSError as e:
            log(f"{p}: {e}")
            continue
        total[p] = c
        log(L(f"{p}: {c}", f"{p}: {c}"))
    return total
