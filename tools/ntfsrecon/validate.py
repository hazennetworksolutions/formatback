"""Structural integrity check of every written file -> OUT/validation.csv + OUT/validation.summary.json.

Named files come from OUT/VOLn_*.manifest.csv (every status except DIR, PLACEHOLDER, ERROR, NO_DATA_ATTR),
carved files from OUT/CARVED.manifest.csv (status KEPT).  The checker is chosen by magic bytes first and by
extension second.  Results:

    ok           the structure was walked and is consistent
    truncated    the structure is consistent but ends before it is complete (end of file missing)
    corrupt      positive evidence of damage (CRC mismatch, broken chain, foreign data inside the structure ...)
    unsupported  nothing could be judged: no checker for this type, structure not recognised, timeout ...
    missing      the file is not on disk
    empty        0 bytes

False positives are avoided with an "anchor" rule: a checker only reports `corrupt` or `truncated` after it has
verified at least one structural element past the magic bytes that random data practically never satisfies
(a CRC-checked chunk, a well-formed DQT/SOF/DHT/SOS segment, a known box with a sane size, a plausible zip local
header ...).  When the structure breaks before any anchor, the result is `unsupported` with a detail starting
with "structure not recognized" ("yapı tanınmadı" in Turkish).  Real cluster damage almost never keeps the
magic bytes while destroying the next few hundred bytes (they share the first cluster); when the first cluster itself is foreign, the magic is gone too and
the file is `corrupt` for formats whose magic is mandatory (and BAD_SIGNATURE in the manifest anyway).

Everything is streamed (bounded windows, never the whole file) and every file has a time budget.
Pure standard library; ffprobe / pdfinfo are used as a second opinion when they are on PATH.
"""
from __future__ import annotations

import codecs
import csv
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import time
import zipfile
import zlib
from array import array
from collections import Counter, defaultdict

from . import progress
from .i18n import L

OK, TRUNC, CORRUPT, UNSUP, MISSING, EMPTY = "ok", "truncated", "corrupt", "unsupported", "missing", "empty"
RESULTS = (OK, TRUNC, CORRUPT, UNSUP, MISSING, EMPTY)
VFIELDS = ["source", "path", "ext", "size", "manifest_status", "check", "detail", "checker"]
SKIP_STATUSES = {"DIR", "PLACEHOLDER", "ERROR", "NO_DATA_ATTR"}
# Detail prefix of `unsupported` results where a checker ran but found no anchor.  It follows the output language;
# readers (summaries, the report) accept both, because a resumed validation.csv may mix languages.
UNREC_EN, UNREC_TR = "structure not recognized", "yapı tanınmadı"
UNREC_PREFIXES = (UNREC_EN, UNREC_TR)
TIMEOUT_PREFIXES = ("timed out", "zaman aşımı")     # detail prefix of per-file timeouts


def unrec_prefix() -> str:
    return L(UNREC_EN, UNREC_TR)


def __getattr__(name):
    # `validate.UNREC` is the prefix in the current language
    if name == "UNREC":
        return unrec_prefix()
    raise AttributeError(name)


WINDOW = 1 << 20
BASE_SECONDS = 30.0               # per-file budget: BASE + size / RATE, at most MAX
RATE = 25 * (1 << 20)
MAX_SECONDS = 3600.0
TEXT_FULL_LIMIT = 256 << 20       # bigger text files are sampled
EXT_TIMEOUT = 120                 # seconds for ffprobe / pdfinfo
BATCH_FILES = 64
BATCH_BYTES = 64 << 20


class Timeout(Exception):
    pass


class Verdict(Exception):
    def __init__(self, result: str, detail: str):
        super().__init__(detail)
        self.result, self.detail = result, detail


def _corrupt(msg):
    raise Verdict(CORRUPT, msg)


def _trunc(msg):
    raise Verdict(TRUNC, msg)


def _unrec(msg):
    raise Verdict(UNSUP, f"{unrec_prefix()}: {msg}")


def _fail(anchored: bool, msg: str):
    """Damage after an anchor is `corrupt`; before it, the structure was simply not recognised."""
    raise Verdict(CORRUPT if anchored else UNSUP, msg if anchored else f"{unrec_prefix()}: {msg}")


def _cut(anchored: bool, msg: str):
    raise Verdict(TRUNC if anchored else UNSUP, msg if anchored else f"{unrec_prefix()}: {msg}")


# --------------------------------------------------------------------------- file access

class Src:
    """Read-only file with a small read window, a deadline and EOF-tolerant reads."""

    def __init__(self, path: str, budget: float):
        self.path = path
        self.f = open(path, "rb", buffering=0)
        self.size = os.fstat(self.f.fileno()).st_size
        self.deadline = time.monotonic() + budget
        self.wbase, self.wdata = 0, b""

    def tick(self):
        if time.monotonic() > self.deadline:
            raise Timeout()

    def _read(self, off: int, n: int) -> bytes:
        self.tick()
        self.f.seek(off)
        out = []
        while n > 0:
            b = self.f.read(min(n, 16 << 20))
            if not b:
                break
            out.append(b)
            n -= len(b)
        return b"".join(out)

    def get(self, off: int, n: int) -> bytes:
        """Bytes [off, off+n) (fewer at EOF).  Small reads are served from a 1 MiB window."""
        if off < 0 or n <= 0 or off >= self.size:
            return b""
        b, w = self.wbase, self.wdata
        if b <= off and off + n <= b + len(w):
            return w[off - b:off - b + n]
        if n >= WINDOW:
            return self._read(off, n)
        self.wdata, self.wbase = self._read(off, WINDOW), off
        return self.wdata[:n]

    def chunks(self, off: int, end: int, bs: int = WINDOW):
        end = min(end, self.size)
        while off < end:
            d = self._read(off, min(bs, end - off))
            if not d:
                return
            yield off, d
            off += len(d)

    def crc32(self, off: int, n: int, crc: int = 0) -> int:
        if n <= 4096:
            return zlib.crc32(self.get(off, n), crc)
        for _, d in self.chunks(off, off + n):
            crc = zlib.crc32(d, crc)
        return crc

    def is_zero(self, off: int, n: int) -> bool:
        for _, d in self.chunks(off, off + n):
            if d.count(0) != len(d):
                return False
        return True

    def close(self):
        try:
            if self.size > (64 << 20) and hasattr(os, "posix_fadvise"):
                os.posix_fadvise(self.f.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
        except OSError:
            pass
        self.f.close()


def _u16le(b, o=0):
    return struct.unpack_from("<H", b, o)[0]


def _u32le(b, o=0):
    return struct.unpack_from("<I", b, o)[0]


def _u32be(b, o=0):
    return struct.unpack_from(">I", b, o)[0]


def _printable4(t: bytes) -> bool:
    return len(t) == 4 and all(0x20 <= c <= 0x7E for c in t)


def _kb(n: int) -> str:
    return f"{n / 1024:.0f} KB" if n < (10 << 20) else f"{n / (1 << 20):.0f} MB"


# --------------------------------------------------------------------------- JPEG

SOF = {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}
JPEG_SEG = SOF | {0xC4, 0xC8, 0xCC, 0xDA, 0xDB, 0xDC, 0xDD, 0xDE, 0xDF, 0xFE} | set(range(0xE0, 0xFE))
JPEG_STANDALONE = {0x01} | set(range(0xD0, 0xD8))
ENTROPY_RX = re.compile(rb"\xff[^\x00\xd0-\xd7\xff]")
JPEG_NAMES = {0xDB: "DQT", 0xC4: "DHT", 0xDA: "SOS", 0xDD: "DRI"}


def _jpeg_seg_ok(m: int, p: bytes) -> bool:
    if m == 0xDB:                                   # DQT: Pq/Tq + 64 or 128 bytes per table
        i = 0
        while i < len(p):
            pq, tq = p[i] >> 4, p[i] & 15
            if pq > 1 or tq > 3:
                return False
            i += 1 + 64 * (pq + 1)
        return i == len(p) and len(p) > 0
    if m == 0xC4:                                   # DHT: Tc/Th + 16 counts + symbols
        i = 0
        while i < len(p):
            if i + 17 > len(p):
                return False
            tc, th = p[i] >> 4, p[i] & 15
            n = sum(p[i + 1:i + 17])
            if tc > 1 or th > 3 or n > 256:
                return False
            i += 17 + n
        return i == len(p)          # an empty DHT (length 2, no tables) is legal; some encoders write one
    if m == 0xDA:                                   # SOS: Ns components
        return len(p) >= 1 and 1 <= p[0] <= 4 and len(p) == 4 + 2 * p[0]
    if m in SOF:
        if len(p) < 6:
            return False
        w, nc = struct.unpack_from(">H", p, 3)[0], p[5]
        return 2 <= p[0] <= 16 and w > 0 and nc >= 1 and len(p) == 6 + 3 * nc
    return True


def _scan_entropy(s: Src, pos: int):
    """First marker in entropy-coded data (FF followed by anything but 00, RSTn or FF)."""
    carry_ff = False
    while pos < s.size:
        d = s._read(pos, WINDOW)
        if not d:
            break
        if carry_ff and d[0] != 0 and not (0xD0 <= d[0] <= 0xD7) and d[0] != 0xFF:
            return pos - 1, d[0]
        m = ENTROPY_RX.search(d)
        if m:
            return pos + m.start(), d[m.start() + 1]
        carry_ff = d[-1] == 0xFF
        pos += len(d)
    return None, None


def check_jpeg(s: Src):
    if s.get(0, 3) != b"\xff\xd8\xff":
        _corrupt(L("no JPEG signature", "JPEG imzası yok"))
    pos, anchored, sof, scans, notes = 2, False, False, 0, []
    while True:
        b = s.get(pos, 1)
        if not b:
            _cut(anchored, L("file ends before the image data", "görüntü verisinden önce dosya bitiyor"))
        if b[0] != 0xFF:
            if anchored:
                look = s.get(pos, 1024)
                hit = next((i for i in range(len(look) - 1) if look[i] == 0xFF
                            and (look[i + 1] in JPEG_SEG or look[i + 1] == 0xD9)), None)
                if hit is not None:
                    notes.append(L(f"{hit} extra bytes before a marker", f"işaretçi öncesi {hit} fazladan bayt"))
                    pos += hit
                    continue
            _fail(anchored, L(f"offset {pos}: expected JPEG marker missing",
                              f"ofset {pos}: beklenen JPEG işaretçisi yok"))
        q = pos + 1
        while s.get(q, 1) == b"\xff" and q - pos < 64:
            q += 1
        mb = s.get(q, 1)
        if not mb:
            _cut(anchored, L("file ends in the middle of a marker", "işaretçinin ortasında dosya bitiyor"))
        m, pos = mb[0], q + 1
        if m == 0xD9:
            if scans:
                break
            _fail(anchored, L("EOI without an image scan (SOS)", "görüntü taraması (SOS) olmadan EOI"))
        if m in JPEG_STANDALONE:
            continue
        if m not in JPEG_SEG:
            _fail(anchored, L(f"offset {pos - 2}: invalid marker FF{m:02X}",
                              f"ofset {pos - 2}: geçersiz işaretçi FF{m:02X}"))
        lb = s.get(pos, 2)
        if len(lb) < 2:
            _cut(anchored, L("file ends in the middle of a segment header", "bölüm başlığının ortasında dosya bitiyor"))
        seglen = struct.unpack(">H", lb)[0]
        if seglen < 2:
            _fail(anchored, L(f"offset {pos}: invalid segment length", f"ofset {pos}: geçersiz bölüm uzunluğu"))
        if m == 0xE1 and s.get(pos + 2, 10)[:6] == b"Exif\0\0" and s.get(pos + 8, 4) in (b"II*\0", b"MM\0*"):
            anchored = True
        if m in SOF or m in (0xDB, 0xC4, 0xDA):
            name = JPEG_NAMES.get(m, "SOF")
            if pos + seglen > s.size:
                _cut(anchored, L(f"file ends in the middle of the {name} segment",
                                 f"{name} bölümünün ortasında dosya bitiyor"))
            if not _jpeg_seg_ok(m, s.get(pos + 2, seglen - 2)):
                _fail(anchored, L(f"offset {pos - 2}: broken {name} segment", f"ofset {pos - 2}: bozuk {name} bölümü"))
            if m == 0xDA and not sof:
                _fail(anchored, L("SOS without SOF (frame header)", "SOF (çerçeve başlığı) olmadan SOS"))
            anchored = True
            sof = sof or m in SOF
        if pos + seglen > s.size:
            _cut(anchored, L(f"FF{m:02X} segment runs past the end of the file",
                             f"FF{m:02X} bölümü dosya sonunu aşıyor"))
        pos += seglen
        if m == 0xDA:
            scans += 1
            mpos, mk = _scan_entropy(s, pos)
            if mpos is None:
                _trunc(L(f"no EOI: the end of the image is missing (file ends in scan {scans})",
                         f"EOI yok: görüntünün sonu eksik ({scans}. taramada dosya bitiyor)"))
            if mk == 0xD9:
                pos = mpos + 2
                break
            if mk in JPEG_SEG:
                pos = mpos
                continue
            _corrupt(L(f"offset {mpos}: invalid marker FF{mk:02X} in the image data (foreign data mixed in)",
                       f"ofset {mpos}: görüntü verisinde geçersiz işaretçi FF{mk:02X} (içine başka veri karışmış)"))
    detail = [L(f"{scans} scans, EOI ok", f"{scans} tarama, EOI tamam")]
    if s.size > pos:
        detail.append(L(f"{s.size - pos} extra bytes after EOI", f"EOI sonrası {s.size - pos} bayt ek veri"))
    return OK, "; ".join(detail + notes)


# --------------------------------------------------------------------------- PNG / GIF / BMP / TIFF

PNG_SIG = b"\x89PNG\r\n\x1a\n"


def _ihdr_plausible(d: bytes) -> bool:
    if len(d) < 13:
        return False
    w, h, depth, ct, comp, flt, il = struct.unpack(">IIBBBBB", d[:13])
    return 0 < w < 1 << 31 and 0 < h < 1 << 31 and depth in (1, 2, 4, 8, 16) and ct in (0, 2, 3, 4, 6) \
        and comp == 0 and flt == 0 and il in (0, 1)


def check_png(s: Src):
    if s.get(0, 8) != PNG_SIG:
        _corrupt(L("no PNG signature", "PNG imzası yok"))
    pos, anchored, first, idat, n = 8, False, True, False, 0
    while True:
        h = s.get(pos, 8)
        if len(h) < 8:
            _cut(anchored, L(f"no IEND: file ends after {n} chunks", f"IEND yok: dosya {n} parçadan sonra bitiyor"))
        ln, typ = struct.unpack(">I4s", h)
        if ln > 0x7FFFFFFF or not typ.isalpha():
            _fail(anchored, L(f"offset {pos}: invalid chunk header", f"ofset {pos}: geçersiz parça başlığı"))
        end = pos + 12 + ln
        if end > s.size:
            _cut(anchored, L(f"{typ.decode()} chunk runs past the end of the file",
                             f"{typ.decode()} parçası dosya sonunu aşıyor"))
        crc = s.crc32(pos + 8, ln, zlib.crc32(typ))
        if crc != _u32be(s.get(pos + 8 + ln, 4)):
            if first:
                if typ == b"IHDR" and ln == 13 and _ihdr_plausible(s.get(pos + 8, 13)):
                    _corrupt(L("IHDR chunk CRC error", "IHDR parçası CRC hatası"))
                _unrec(L("CRC of the first chunk does not match", "ilk parçanın CRC'si tutmuyor"))
            _corrupt(L(f"offset {pos}: {typ.decode()} chunk CRC error (content damaged)",
                       f"ofset {pos}: {typ.decode()} parçası CRC hatası (içerik bozulmuş)"))
        anchored, first, n = True, False, n + 1
        idat = idat or typ == b"IDAT"
        pos = end
        if typ == b"IEND":
            break
    if not idat:
        _corrupt(L("no IDAT (image data) chunk", "IDAT (görüntü verisi) parçası yok"))
    tail = L(f"; {s.size - pos} extra bytes after IEND",
             f"; IEND sonrası {s.size - pos} bayt ek veri") if s.size > pos else ""
    return OK, L(f"{n} chunks, all CRCs ok{tail}", f"{n} parça, tüm CRC'ler tamam{tail}")


def _gif_subblocks(s: Src, pos: int, anchored: bool) -> int:
    while True:
        b = s.get(pos, 1)
        if not b:
            _cut(anchored, L("file ends in the middle of a data block", "veri bloğunun ortasında dosya bitiyor"))
        pos += 1 + b[0]
        if b[0] == 0:
            return pos
        if pos > s.size:
            _cut(anchored, L("data block runs past the end of the file", "veri bloğu dosya sonunu aşıyor"))


def check_gif(s: Src):
    h = s.get(0, 13)
    if h[:6] not in (b"GIF87a", b"GIF89a"):
        _corrupt(L("no GIF signature", "GIF imzası yok"))
    if len(h) < 13:
        _unrec(L("screen descriptor missing", "ekran tanımı eksik"))
    pos = 13 + (3 * (2 << (h[10] & 7)) if h[10] & 0x80 else 0)
    anchored, frames = False, 0
    while True:
        b = s.get(pos, 1)
        if not b:
            _cut(anchored, L(f"no GIF trailer (3B): file ends after {frames} frames",
                             f"GIF sonu (3B) yok: dosya {frames} kareden sonra bitiyor"))
        c = b[0]
        if c == 0x3B:
            break
        if c == 0x21:
            lab = s.get(pos + 1, 2)
            if len(lab) < 2:
                _cut(anchored, L("file ends in an extension block", "uzantı bloğunda dosya bitiyor"))
            if (lab[0] == 0xF9 and lab[1] == 4) or (lab[0] == 0xFF and lab[1] == 11) or (lab[0] == 0x01 and lab[1] == 12):
                anchored = True
            elif lab[0] not in (0xFE, 0xF9, 0xFF, 0x01):
                _fail(anchored, L(f"offset {pos}: unknown extension block", f"ofset {pos}: bilinmeyen uzantı bloğu"))
            pos = _gif_subblocks(s, pos + 2, anchored)
        elif c == 0x2C:
            d = s.get(pos + 1, 9)
            if len(d) < 9:
                _cut(anchored, L("file ends in an image descriptor", "görüntü tanımında dosya bitiyor"))
            w, hh = struct.unpack_from("<HH", d, 4)
            pos += 10 + (3 * (2 << (d[8] & 7)) if d[8] & 0x80 else 0)
            lzw = s.get(pos, 1)
            if not lzw:
                _cut(anchored, L("file ends before the image data", "görüntü verisinden önce dosya bitiyor"))
            if not (1 <= lzw[0] <= 12) or w == 0 or hh == 0:
                _fail(anchored, L(f"offset {pos}: invalid image descriptor", f"ofset {pos}: geçersiz görüntü tanımı"))
            anchored = True
            pos = _gif_subblocks(s, pos + 1, anchored)
            frames += 1
        else:
            if anchored and s.is_zero(pos, s.size - pos):
                _trunc(L(f"no GIF trailer (3B), zero padding after {frames} frames",
                         f"GIF sonu (3B) yok, {frames} kareden sonra sıfır dolgu"))
            _fail(anchored, L(f"offset {pos}: invalid block start 0x{c:02X}",
                              f"ofset {pos}: geçersiz blok başlangıcı 0x{c:02X}"))
    tail = L(f"; {s.size - pos - 1} extra bytes at the end",
             f"; sonda {s.size - pos - 1} bayt ek veri") if s.size > pos + 1 else ""
    return OK, L(f"{frames} frames, GIF trailer ok{tail}", f"{frames} kare, GIF sonu tamam{tail}")


DIB_SIZES = (12, 16, 40, 52, 56, 64, 108, 124)


def check_bmp(s: Src):
    h = s.get(0, 54)
    if h[:2] != b"BM":
        _corrupt(L("no BMP signature", "BMP imzası yok"))
    if len(h) < 26:
        _unrec(L("BMP header missing", "BMP başlığı eksik"))
    bfsize, off, dib = _u32le(h, 2), _u32le(h, 10), _u32le(h, 14)
    if dib not in DIB_SIZES:
        _unrec(L("invalid DIB header size", "DIB başlık boyutu geçersiz"))
    if dib == 12:
        w, hh, planes, bpp = struct.unpack_from("<HHHH", h, 18)
        comp, img = 0, 0
    else:
        if len(h) < 54 and dib >= 40:
            _unrec(L("DIB header missing", "DIB başlığı eksik"))
        w, hh, planes, bpp = struct.unpack_from("<iiHH", h, 18)
        comp, img = (struct.unpack_from("<II", h, 30) if len(h) >= 38 else (0, 0))
    if planes != 1 or bpp not in (1, 2, 4, 8, 16, 24, 32, 48, 64) or w <= 0 or hh == 0 or comp > 13:
        _unrec(L("BMP header fields make no sense", "BMP başlık alanları mantıksız"))
    need = ((bpp * w + 31) // 32) * 4 * abs(hh) if comp in (0, 3, 6) else img
    if need > 1 << 34:
        _corrupt(L("image dimensions make no sense", "görüntü boyutları mantıksız"))
    notes = []
    if off >= s.size:
        _trunc(L("file ends before the pixel data starts", "piksel verisi başlamadan dosya bitiyor"))
    if off + need > s.size:
        _trunc(L(f"pixel data incomplete ({off + need - s.size} bytes missing)",
                 f"piksel verisi eksik ({off + need - s.size} bayt)"))
    if bfsize and bfsize != s.size:
        notes.append(L(f"size in header {bfsize}", f"başlıktaki boyut {bfsize}"))
    return OK, "; ".join([f"{w}x{abs(hh)} {bpp} bit"] + notes)


TIFF_TYPES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8, 13: 4, 16: 8, 17: 8, 18: 8}


def check_tiff(s: Src):
    h = s.get(0, 8)
    if h[:4] in (b"II*\0", b"II+\0"):
        e = "<"
    elif h[:4] in (b"MM\0*", b"MM\0+"):
        e = ">"
    else:
        _corrupt(L("no TIFF signature", "TIFF imzası yok"))
    if h[2:4] in (b"+\0", b"\0+"):
        raise Verdict(UNSUP, L("BigTIFF: no built-in checker", "BigTIFF: yerleşik denetleyici yok"))
    if len(h) < 8:
        _unrec(L("TIFF header missing", "TIFF başlığı eksik"))
    ifd = struct.unpack(e + "I", h[4:8])[0]
    if ifd < 8 or ifd >= s.size:
        _unrec(L("first IFD is outside the file", "ilk IFD dosyanın dışında"))
    seen, n_ifd, anchored, notes, maxend = set(), 0, False, [], 0
    while ifd and n_ifd < 512:
        if ifd in seen:
            notes.append(L("IFD loop", "IFD döngüsü"))
            break
        seen.add(ifd)
        cb = s.get(ifd, 2)
        if len(cb) < 2:
            _cut(anchored, L("IFD runs past the end of the file", "IFD dosya sonunu aşıyor"))
        cnt = struct.unpack(e + "H", cb)[0]
        if not 0 < cnt <= 4096:
            if n_ifd == 0:
                _unrec(L("IFD entry count makes no sense", "IFD girdi sayısı mantıksız"))
            notes.append(L(f"IFD {n_ifd + 1} could not be read", f"{n_ifd + 1}. IFD okunamadı"))
            break
        ent = s.get(ifd + 2, cnt * 12 + 4)
        if len(ent) < cnt * 12 + 4:
            _cut(anchored, L("IFD runs past the end of the file", "IFD dosya sonunu aşıyor"))
        tags, arrays = [], {}
        for i in range(cnt):
            tag, typ, count, val = struct.unpack_from(e + "HHII", ent, i * 12)
            if typ not in TIFF_TYPES:
                if n_ifd == 0:
                    _unrec(L("invalid IFD entry type", "IFD girdi türü geçersiz"))
                continue
            tags.append(tag)
            nbytes = TIFF_TYPES[typ] * count
            if nbytes > 4 and val + nbytes > s.size and n_ifd == 0 and len(tags) > 1:
                _trunc(L(f"data of tag {tag} is past the end of the file",
                         f"etiket {tag} verisi dosya sonunun ötesinde"))
            if tag in (273, 279, 324, 325) and typ in (3, 4) and 0 < count <= 1_000_000:
                raw = ent[i * 12 + 8:i * 12 + 12] if nbytes <= 4 else s.get(val, nbytes)
                if len(raw) == nbytes:
                    arrays[tag] = struct.unpack(e + ("H" if typ == 3 else "I") * count, raw)
        if n_ifd == 0:
            asc = sum(1 for a, b in zip(tags, tags[1:]) if a < b)
            if len(tags) < 3 or asc < 0.9 * (len(tags) - 1):
                _unrec(L("IFD entries do not look like TIFF", "IFD girdileri TIFF'e benzemiyor"))
            anchored = True
        for o, c in ((273, 279), (324, 325)):
            if o in arrays and c in arrays:
                for a, b in zip(arrays[o], arrays[c]):
                    maxend = max(maxend, a + b)
        n_ifd += 1
        ifd = struct.unpack(e + "I", ent[cnt * 12:cnt * 12 + 4])[0]
        if ifd >= s.size:
            _trunc(L("next IFD is past the end of the file", "sonraki IFD dosya sonunun ötesinde"))
    if maxend > s.size:
        _trunc(L(f"image data is past the end of the file ({maxend - s.size} bytes missing)",
                 f"görüntü verisi dosya sonunun ötesinde ({maxend - s.size} bayt eksik)"))
    return OK, "; ".join([f"{n_ifd} IFD"] + notes)


# --------------------------------------------------------------------------- PDF

WS = rb"[\x00\t\n\x0c\r ]"
PDF_OBJ_RX = re.compile(rb"(?<![0-9])\d{1,10}" + WS + rb"+\d{1,5}" + WS + rb"+obj(?![A-Za-z])")
PDF_AT_RX = re.compile(WS + rb"*(\d{1,10})" + WS + rb"+(\d{1,5})" + WS + rb"+obj")


def _pdf_xref_classic(s: Src, x: int):
    """In-use (num, gen, offset) samples of a classic xref table at x, or None if it cannot be parsed."""
    pos = x + s.get(x, 64).index(b"xref") + 4
    subs, total = [], 0
    for _ in range(100000):
        blk = s.get(pos, 64)
        m = re.match(WS + rb"*", blk)
        pos += m.end()
        blk = s.get(pos, 64)
        if blk.startswith(b"trailer") or not blk:
            break
        m = re.match(rb"(\d+)[ \t]+(\d+)[ \t]*(\r\n|\r|\n)", blk)
        if not m:
            return None
        start, count = int(m.group(1)), int(m.group(2))
        pos += m.end()
        e = s.get(pos, 24)
        em = re.match(rb"\d{10} \d{5} [nf](\r\n| \r| \n|\r|\n)", e)
        if count and not em:
            return None
        stride = em.end() if count else 20
        subs.append((start, count, pos, stride))
        total += count
        pos += count * stride
        s.tick()
    if not subs:
        return None
    step = max(1, total // 256)
    out, gi = [], 0
    for start, count, p, stride in subs:
        for i in range((-gi) % step, count, step):      # every step-th entry over all subsections
            e = s.get(p + i * stride, 18)
            if len(e) == 18 and e[17:18] == b"n" and e[:10].isdigit() and e[11:16].isdigit():
                off, gen = int(e[:10]), int(e[11:16])
                if off:
                    out.append((start + i, gen, off))
        gi += count
    return out


def _png_unpredict(data: bytes, cols: int) -> bytes:
    row = cols + 1
    prev = bytearray(cols)
    out = bytearray()
    for i in range(0, len(data) - row + 1, row):
        ft, r = data[i], bytearray(data[i + 1:i + row])
        if ft == 1:
            for j in range(1, cols):
                r[j] = (r[j] + r[j - 1]) & 255
        elif ft == 2:
            for j in range(cols):
                r[j] = (r[j] + prev[j]) & 255
        elif ft == 3:
            for j in range(cols):
                r[j] = (r[j] + (((r[j - 1] if j else 0) + prev[j]) >> 1)) & 255
        elif ft == 4:
            for j in range(cols):
                a, b, c = (r[j - 1] if j else 0), prev[j], (prev[j - 1] if j else 0)
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                r[j] = (r[j] + (a if pa <= pb and pa <= pc else b if pb <= pc else c)) & 255
        out += r
        prev = r
    return bytes(out)


def _pdf_xref_stream(s: Src, x: int):
    head = s.get(x, 16384)
    si = head.find(b"stream")
    if si < 0:
        return None
    d = head[:si]
    w = re.search(rb"/W\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s*\]", d)
    if not w or b"/XRef" not in d:
        return None
    W = [int(v) for v in w.groups()]
    flt = re.search(rb"/Filter\s*\[?\s*/(\w+)", d)
    if flt and flt.group(1) != b"FlateDecode":
        return None
    size_m = re.search(rb"/Size\s+(\d+)", d)
    idx_m = re.search(rb"/Index\s*\[([\d\s]+)\]", d)
    pred = re.search(rb"/Predictor\s+(\d+)", d)
    cols = re.search(rb"/Columns\s+(\d+)", d)
    ln = re.search(rb"/Length\s+(\d+)(\s+\d+\s+R)?", d)
    start = x + si + 6
    start += 2 if s.get(start, 2) == b"\r\n" else 1
    if ln and not ln.group(2):
        length = int(ln.group(1))
    else:
        tail = s.get(start, 64 << 20)
        e = tail.find(b"endstream")
        if e < 0:
            return None
        length = e
    raw = s.get(start, min(length, 64 << 20))
    data = zlib.decompressobj().decompress(raw, 256 << 20) if flt else raw
    if pred and int(pred.group(1)) >= 10:
        data = _png_unpredict(data, int(cols.group(1)) if cols else 1)
    rw = sum(W)
    if rw == 0:
        return None
    if idx_m:
        nums = [int(v) for v in idx_m.group(1).split()]
        ranges = list(zip(nums[0::2], nums[1::2]))
    else:
        ranges = [(0, int(size_m.group(1)) if size_m else len(data) // rw)]
    total = len(data) // rw
    step = max(1, total // 256)
    out, k = [], 0

    def fld(row, a, n, default):
        if n == 0:
            return default
        return int.from_bytes(row[a:a + n], "big")
    for start_n, count in ranges:
        for i in range(count):
            if k >= total:
                break
            if k % step == 0:
                row = data[k * rw:(k + 1) * rw]
                t = fld(row, 0, W[0], 1)
                if t == 1:
                    off = fld(row, W[0], W[1], 0)
                    if off:
                        out.append((start_n + i, fld(row, W[0] + W[1], W[2], 0), off))
            k += 1
    return out


def check_pdf(s: Src):
    head = s.get(0, 1024)
    hidx = head.find(b"%PDF-")
    if hidx < 0:
        _corrupt(L("no PDF header (%PDF-)", "PDF başlığı (%PDF-) yok"))
    if not PDF_OBJ_RX.search(s.get(0, 65536)):
        _unrec(L("no PDF object in the first 64 KB", "ilk 64 KB içinde PDF nesnesi yok"))
    tail_n = min(s.size, 65536)
    tail = s.get(s.size - tail_n, tail_n)
    e = tail.rfind(b"%%EOF")
    if e < 0:
        tail_n = min(s.size, 1 << 20)
        tail = s.get(s.size - tail_n, tail_n)
        e = tail.rfind(b"%%EOF")
    if e < 0:
        _trunc(L("no %%EOF: the end of the file is missing", "%%EOF yok: dosyanın sonu eksik"))
    notes = []
    tbase = s.size - tail_n
    after = s.size - (tbase + e + 5)
    if after > 1024:
        notes.append(L(f"{after} extra bytes after %%EOF", f"%%EOF sonrası {after} bayt ek veri"))
    sx = tail.rfind(b"startxref", 0, e)
    m = re.match(WS + rb"*(\d+)", tail[sx + 9:sx + 40]) if sx >= 0 else None
    if not m:
        return OK, "; ".join([L("header and %%EOF ok", "başlık ve %%EOF tamam"),
                              L("no startxref (readers can repair this)", "startxref yok (okuyucular onarabilir)")]
                             + notes)
    x = int(m.group(1))
    samples, kind = None, ""
    for base in (x, x + hidx) if hidx else (x,):
        blk = s.get(base, 64)
        try:
            if blk.lstrip(b"\x00\t\n\x0c\r ").startswith(b"xref"):
                samples, kind, x = _pdf_xref_classic(s, base), L("xref table", "xref tablosu"), base
            elif PDF_AT_RX.match(blk):
                samples, kind, x = _pdf_xref_stream(s, base), L("xref stream", "xref akışı"), base
        except (ValueError, zlib.error, IndexError, OverflowError):
            samples = None
        if kind:
            break
    if not kind:
        notes.append(L("startxref points to the wrong place (readers can repair this)",
                       "startxref hatalı yeri gösteriyor (okuyucular onarabilir)"))
        return OK, "; ".join([L("header and %%EOF ok", "başlık ve %%EOF tamam")] + notes)
    if not samples:
        notes.append(L(f"{kind} could not be decoded, object positions not checked",
                       f"{kind} çözülemedi, nesne yerleri denetlenmedi"))
        return OK, "; ".join([L("header and %%EOF ok", "başlık ve %%EOF tamam")] + notes)
    good = shifted = 0
    missing = []
    for num, gen, off in samples:
        found = False
        for o in (off, off + hidx) if hidx else (off,):
            mm = PDF_AT_RX.match(s.get(o, 48))
            if mm and int(mm.group(1)) == num:
                found = True
                break
        if found:
            good += 1
            continue
        lo = max(0, off - 1024)
        win = s.get(lo, 2048 + 64)
        if re.search(rb"(?<!\d)" + str(num).encode() + WS + rb"+" + str(gen).encode() + WS + rb"+obj", win):
            shifted += 1
        else:
            missing.append((num, off))
    if missing:
        num, off = missing[0]
        _corrupt(L(f"{kind}: {len(missing)} of {len(samples)} checked objects are not where they should be "
                   f"(e.g. object {num} @ {off}); content damaged",
                   f"{kind}: denetlenen {len(samples)} nesneden {len(missing)} tanesi yerinde yok "
                   f"(ör. nesne {num} @ {off}); içerik bozulmuş"))
    if shifted:
        notes.append(L(f"{shifted} objects shifted by a few bytes (readers can repair this)",
                       f"{shifted} nesne birkaç bayt kaymış (okuyucular onarabilir)"))
    return OK, "; ".join([L(f"{kind} ok, {good + shifted}/{len(samples)} objects in place",
                            f"{kind} tamam, {good + shifted}/{len(samples)} nesne yerinde")] + notes)


# --------------------------------------------------------------------------- ZIP family

OOXML_EXT = {"docx", "docm", "dotx", "dotm", "xlsx", "xlsm", "xltx", "xltm", "xlsb", "pptx", "pptm", "potx", "potm",
             "ppsx", "ppsm", "vsdx", "thmx"}
OOXML_MAIN = {"docx": "word/", "docm": "word/", "dotx": "word/", "dotm": "word/", "xlsx": "xl/", "xlsm": "xl/",
              "xltx": "xl/", "xltm": "xl/", "xlsb": "xl/", "pptx": "ppt/", "pptm": "ppt/", "potx": "ppt/",
              "potm": "ppt/", "ppsx": "ppt/", "ppsm": "ppt/", "vsdx": "visio/"}
ODF_EXT = {"odt", "ods", "odp", "odg", "odf", "ott", "ots", "otp", "epub"}
ZIP_METHODS = {0, 1, 6, 8, 9, 12, 14, 19, 93, 95, 96, 97, 98, 99}


def _zip_local_plausible(h: bytes) -> bool:
    if len(h) < 30 or h[:4] != b"PK\x03\x04":
        return False
    ver, flags, method = struct.unpack_from("<HHH", h, 4)
    nlen, xlen = struct.unpack_from("<HH", h, 26)
    if (ver & 0xFF) > 63 or flags & 0xD780 or method not in ZIP_METHODS or not 1 <= nlen <= 1024 or xlen > 8192:
        return False
    name = h[30:30 + nlen]
    return len(name) == nlen and not any(c < 0x20 for c in name)


def _zip_walk_locals(s: Src) -> str:
    """No central directory: walk local headers.  Returns TRUNC or CORRUPT."""
    pos = 0
    for _ in range(1_000_000):
        h = s.get(pos, 30)
        if len(h) < 30:
            return TRUNC
        if h[:4] in (b"PK\x01\x02", b"PK\x05\x06", b"PK\x06\x06"):
            return CORRUPT             # a central directory starts but zipfile could not read it
        if not _zip_local_plausible(h + s.get(pos + 30, 1024)):
            return CORRUPT
        flags = _u16le(h, 6)
        csize = _u32le(h, 18)
        nlen, xlen = struct.unpack_from("<HH", h, 26)
        if flags & 8:
            return TRUNC               # size only in the data descriptor: cannot walk further
        pos += 30 + nlen + xlen + csize
        if pos > s.size:
            return TRUNC
        s.tick()
    return TRUNC


def check_zip(s: Src, ext: str = ""):
    head = s.get(0, 1100)
    anchored = _zip_local_plausible(head)
    try:
        zf = zipfile.ZipFile(s.path)
    except zipfile.BadZipFile as e:
        if not head.startswith(b"PK"):
            _corrupt(L("no ZIP signature", "ZIP imzası yok"))
        if not anchored:
            if head[:4] == b"PK\x05\x06" and s.size == 22:
                return OK, L("empty archive", "boş arşiv")
            _unrec(L("first local header does not look like ZIP", "ilk yerel başlık ZIP'e benzemiyor"))
        kind = _zip_walk_locals(s)
        msg = str(e)
        if kind == TRUNC and "not a zip file" in msg:
            _trunc(L("no central directory (end of file): file is cut short",
                     "merkezi dizin (dosyanın sonu) yok: dosya kesik"))
        _corrupt(L(f"central directory broken ({msg})", f"merkezi dizin bozuk ({msg})"))
    except (OSError, ValueError, NotImplementedError, EOFError) as e:
        _fail(anchored, L(f"archive could not be opened ({type(e).__name__}: {e})",
                          f"arşiv açılamadı ({type(e).__name__}: {e})"))
    notes = []
    with zf:
        infos = zf.infolist()
        if not infos:
            if head[:4] == b"PK\x05\x06" and s.size == 22 + _u16le(head, 20):
                return OK, L("empty archive", "boş arşiv")
            if not anchored:
                _unrec(L("central directory empty and first local header does not look like ZIP",
                         "merkezi dizin boş ve ilk yerel başlık ZIP'e benzemiyor"))
            _corrupt(L("central directory empty but the archive has data", "merkezi dizin boş ama arşivde veri var"))
        if not head.startswith(b"PK"):
            notes.append(L("extra data before the archive (may be a self-extracting archive)",
                           "arşivin önünde ek veri (kendiliğinden açılan arşiv olabilir)"))
        bad, skipped, checked = [], 0, 0
        for info in infos:
            if info.is_dir():
                continue
            if info.flag_bits & 1:
                skipped += 1
                continue
            try:
                with zf.open(info) as f:
                    while True:
                        s.tick()
                        if not f.read(WINDOW):
                            break
                checked += 1
            except (NotImplementedError, RuntimeError):
                skipped += 1
            except Timeout:
                raise
            except Exception as e:  # noqa: BLE001 - zlib.error, BadZipFile (CRC), EOFError, lzma errors ...
                bad.append(f"{info.filename} ({type(e).__name__})")
                if len(bad) > 50:
                    break
        names = {n.lower() for n in zf.namelist()}
    if bad:
        _corrupt(L(f"{len(bad)} members broken (CRC/compression error): ",
                   f"{len(bad)} üye bozuk (CRC/sıkıştırma hatası): ") + ", ".join(bad[:3]))
    if ext in OOXML_EXT:
        if "[content_types].xml" not in names:
            if any(n.startswith(("word/", "xl/", "ppt/", "_rels/")) for n in names):
                _corrupt(L("Office document but no [Content_Types].xml", "Office belgesi ama [Content_Types].xml yok"))
            notes.append(L("not an Office document, plain ZIP", "Office belgesi değil, sıradan ZIP"))
        elif not any(n.startswith(OOXML_MAIN.get(ext, "")) for n in names):
            notes.append(L(f"no {OOXML_MAIN.get(ext)} part", f"{OOXML_MAIN.get(ext)} bölümü yok"))
    if ext in ODF_EXT and "mimetype" not in names:
        notes.append(L("no mimetype member", "mimetype üyesi yok"))
    if skipped:
        notes.append(L(f"{skipped} members encrypted/unsupported method, CRC not checked",
                       f"{skipped} üye şifreli/desteklenmeyen yöntem, CRC denetlenmedi"))
    return OK, "; ".join([L(f"CRC ok for {checked} members", f"{checked} üyenin CRC'si tamam")] + notes)


# --------------------------------------------------------------------------- OLE2 (doc/xls/ppt/msg/msi)

OLE_SIG = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
MAXREGSECT, DIFSECT, FATSECT, ENDOFCHAIN, FREESECT = 0xFFFFFFFA, 0xFFFFFFFC, 0xFFFFFFFD, 0xFFFFFFFE, 0xFFFFFFFF
NOSTREAM = 0xFFFFFFFF
OLE_EXPECT = {"doc": ("worddocument",), "dot": ("worddocument",), "xls": ("workbook", "book"),
              "xlt": ("workbook", "book"), "ppt": ("powerpoint document",), "pps": ("powerpoint document",),
              "pot": ("powerpoint document",)}


def check_ole(s: Src, ext: str = ""):
    h = s.get(0, 512)
    if h[:8] != OLE_SIG:
        _corrupt(L("no OLE2 signature", "OLE2 imzası yok"))
    if len(h) < 512:
        _trunc(L("OLE2 header missing", "OLE2 başlığı eksik"))
    _minor, major, bom, sshift, mshift = struct.unpack_from("<HHHHH", h, 24)
    if bom != 0xFFFE or major not in (3, 4) or sshift not in (9, 12) or mshift != 6:
        _corrupt(L("invalid OLE2 header", "OLE2 başlığı geçersiz"))
    ss = 1 << sshift
    _ndir, nfat, dir1, _tx, cutoff, minifat1, nminifat, difat1, ndifat = struct.unpack_from("<9I", h, 40)
    nsec = (s.size - ss + ss - 1) // ss
    if nsec <= 0:
        _trunc(L("OLE2 ends after the header", "OLE2 başlıktan sonra bitiyor"))
    notes = []
    fat_secs = []
    for v in struct.unpack_from("<109I", h, 76):
        if v == FREESECT:
            break
        fat_secs.append(v)
    cur, seen = difat1, set()
    while cur not in (ENDOFCHAIN, FREESECT) and len(seen) <= ndifat + 1:
        if cur > MAXREGSECT:
            _corrupt(L("invalid value in the DIFAT chain", "DIFAT zincirinde geçersiz değer"))
        if cur >= nsec:
            _trunc(L("DIFAT sector is past the end of the file", "DIFAT sektörü dosya sonunun ötesinde"))
        if cur in seen:
            _corrupt(L("DIFAT loop", "DIFAT döngüsü"))
        seen.add(cur)
        d = s.get((cur + 1) * ss, ss)
        if len(d) < ss:
            _trunc(L("DIFAT sector missing", "DIFAT sektörü eksik"))
        vals = struct.unpack(f"<{ss // 4}I", d)
        fat_secs.extend(v for v in vals[:-1] if v != FREESECT)
        cur = vals[-1]
    if not fat_secs or nfat == 0:
        _corrupt(L("no FAT table", "FAT tablosu yok"))
    if len(fat_secs) != nfat:
        notes.append(L(f"FAT sector count differs from the header ({len(fat_secs)}/{nfat})",
                       f"FAT sektör sayısı başlıktakinden farklı ({len(fat_secs)}/{nfat})"))
    if len(fat_secs) * ss > (512 << 20):
        raise Verdict(UNSUP, L("FAT too large, not checked", "FAT çok büyük, denetlenmedi"))
    fat = array("I")
    for fs in fat_secs:
        if fs > MAXREGSECT:
            _corrupt(L("invalid value in the FAT sector list", "FAT sektör listesinde geçersiz değer"))
        if fs >= nsec:
            _trunc(L("FAT sector is past the end of the file", "FAT sektörü dosya sonunun ötesinde"))
        d = s.get((fs + 1) * ss, ss)
        if len(d) < ss:
            _trunc(L("FAT sector missing", "FAT sektörü eksik"))
        fat.frombytes(d)
    if sys.byteorder == "big":
        fat.byteswap()
    used = bytearray(len(fat))
    for fs in fat_secs:
        if fs < len(used):
            used[fs] = 1
    for x in seen:
        if x < len(used):
            used[x] = 1

    def chain(start: int, what: str, want: bool = False):
        out, n, c = [], 0, start
        while c != ENDOFCHAIN:
            if c > MAXREGSECT:
                _corrupt(L(f"{what}: invalid value 0x{c:08X} in the chain",
                           f"{what}: zincirde geçersiz değer 0x{c:08X}"))
            if c >= nsec:
                _trunc(L(f"{what}: chain goes past the end of the file",
                         f"{what}: zincir dosya sonunun ötesine gidiyor"))
            if c >= len(fat):
                _corrupt(L(f"{what}: chain leaves the FAT", f"{what}: zincir FAT'in dışına çıkıyor"))
            if used[c]:
                _corrupt(L(f"{what}: chain loop / cross-link", f"{what}: zincir döngüsü / çapraz bağlantı"))
            used[c] = 1
            n += 1
            if want:
                out.append(c)
            c = fat[c]
            if n & 0xFFFF == 0:
                s.tick()
        return out if want else n

    dsecs = chain(dir1, "dizin", True)
    if not dsecs:
        _corrupt(L("no directory", "dizin yok"))
    ents = []
    for ds in dsecs:
        d = s.get((ds + 1) * ss, ss)
        if len(d) < ss:
            _trunc(L("directory sector missing", "dizin sektörü eksik"))
        for i in range(0, ss, 128):
            e = d[i:i + 128]
            nlen, typ = _u16le(e, 64), e[66]
            left, right, child = struct.unpack_from("<III", e, 68)
            start, size = _u32le(e, 116), struct.unpack_from("<Q", e, 120)[0]
            if major == 3:
                size &= 0xFFFFFFFF
            name = e[:max(0, min(nlen, 64) - 2)].decode("utf-16-le", "replace")
            ents.append((name, typ, nlen, left, right, child, start, size))
    if not ents or ents[0][1] != 5:
        _corrupt(L("no root directory entry", "kök dizin girdisi yok"))
    n_ent = len(ents)
    for name, typ, nlen, left, right, child, start, size in ents:
        if typ == 0:
            continue
        if typ not in (1, 2, 5) or nlen > 64 or nlen % 2:
            _corrupt(L("directory entry broken", "dizin girdisi bozuk"))
        if any(x != NOSTREAM and x >= n_ent for x in (left, right, child)):
            _corrupt(L("directory tree broken", "dizin ağacı bozuk"))
    root = ents[0]
    mini_n = 0
    if root[7] > 0 and root[6] != ENDOFCHAIN:
        mini_n = chain(root[6], L("mini stream", "mini akış"))
        if mini_n * ss < root[7]:
            _corrupt(L("mini stream chain too short", "mini akış zinciri kısa"))
    minifat = array("I")
    if nminifat and minifat1 != ENDOFCHAIN:
        for ms in chain(minifat1, "mini FAT", True):
            minifat.frombytes(s.get((ms + 1) * ss, ss))
        if sys.byteorder == "big":
            minifat.byteswap()
    mused = bytearray(len(minifat))
    n_streams = 0
    for name, typ, nlen, left, right, child, start, size in ents[1:]:
        if typ != 2 or size == 0:
            continue
        n_streams += 1
        if size < cutoff:
            n, c = 0, start
            while c != ENDOFCHAIN:
                if c >= len(minifat) or c * 64 >= root[7]:
                    _corrupt(L(f"'{name}': invalid mini chain", f"'{name}': mini zincir geçersiz"))
                if mused[c]:
                    _corrupt(L(f"'{name}': mini chain loop", f"'{name}': mini zincir döngüsü"))
                mused[c] = 1
                n += 1
                c = minifat[c]
            if n * 64 < size:
                _corrupt(L(f"'{name}': mini chain too short", f"'{name}': mini zincir kısa"))
        else:
            n = chain(start, f"'{name}'")
            if n * ss < size:
                _corrupt(L(f"'{name}': stream chain too short ({n * ss} < {size})",
                           f"'{name}': akış zinciri kısa ({n * ss} < {size})"))
    names = {e[0].lower() for e in ents if e[1] in (1, 2)}
    exp = OLE_EXPECT.get(ext)
    if exp and not any(x in names for x in exp):
        notes.append(L(f"expected stream '{exp[0]}' missing", f"beklenen '{exp[0]}' akışı yok"))
    if ext == "msg" and not any(n.startswith("__substg1.0_") for n in names):
        notes.append(L("no Outlook message streams", "Outlook ileti akışları yok"))
    if "encryptedpackage" in names:
        notes.append(L("password-protected Office document", "parola korumalı Office belgesi"))
    return OK, "; ".join([L(f"{n_streams} streams, FAT chains consistent",
                            f"{n_streams} akış, FAT zincirleri tutarlı")] + notes)


# --------------------------------------------------------------------------- RAR / 7z

def _vint(b: bytes, i: int):
    r = sh = 0
    while True:
        c = b[i]
        i += 1
        r |= (c & 0x7F) << sh
        if not c & 0x80:
            return r, i
        sh += 7
        if sh > 63:
            raise ValueError("vint")


def _rar5(s: Src):
    pos, anchored, nfiles = 8, False, 0
    while True:
        b = s.get(pos, 7)
        if len(b) < 5:
            _cut(anchored, L(f"no end-of-archive header: file ends after {nfiles} files",
                             f"arşiv sonu başlığı yok: dosya {nfiles} dosyadan sonra bitiyor"))
        crc = _u32le(b)
        try:
            hsize, j = _vint(b, 4)
        except (IndexError, ValueError):
            _fail(anchored, L(f"offset {pos}: invalid header size", f"ofset {pos}: geçersiz başlık boyutu"))
        if hsize == 0 or hsize > (2 << 20) or j > 7:
            _fail(anchored, L(f"offset {pos}: invalid header size", f"ofset {pos}: geçersiz başlık boyutu"))
        hdr = s.get(pos + 4, j - 4 + hsize)
        if len(hdr) < j - 4 + hsize:
            _cut(anchored, L("file ends in the middle of a header", "başlığın ortasında dosya bitiyor"))
        try:
            k = j - 4
            typ, k = _vint(hdr, k)
            flags, k = _vint(hdr, k)
            data = 0
            if flags & 1:
                _, k = _vint(hdr, k)
            if flags & 2:
                data, k = _vint(hdr, k)
        except (IndexError, ValueError):
            typ, data = -1, 0
        if zlib.crc32(hdr) != crc:
            if anchored or typ in (1, 4):
                _corrupt(L(f"offset {pos}: header CRC error", f"ofset {pos}: başlık CRC hatası"))
            _unrec(L("CRC of the first header does not match", "ilk başlığın CRC'si tutmuyor"))
        if typ not in (1, 2, 3, 4, 5):
            _fail(anchored, L(f"offset {pos}: unknown header type {typ}", f"ofset {pos}: bilinmeyen başlık türü {typ}"))
        anchored = True
        if typ == 4:
            return OK, L("headers are encrypted; only the first header was checked",
                         "başlıklar şifreli; yalnızca ilk başlık denetlendi")
        nxt = pos + 4 + len(hdr) + data
        if typ == 2:
            nfiles += 1
        if typ == 5:
            tail = L(f"; {s.size - nxt} extra bytes at the end",
                     f"; sonda {s.size - nxt} bayt ek veri") if s.size > nxt else ""
            return OK, L(f"RAR5, {nfiles} files, header CRCs ok (data CRCs cannot be checked without extracting){tail}",
                         f"RAR5, {nfiles} dosya, başlık CRC'leri tamam (veri CRC'leri açılmadan denetlenemez){tail}")
        if nxt > s.size:
            _trunc(L(f"data of file {nfiles} runs past the end of the file",
                     f"{nfiles}. dosyanın verisi dosya sonunu aşıyor"))
        pos = nxt
        s.tick()


def _rar4(s: Src):
    pos, anchored, nfiles = 7, False, 0
    while True:
        b = s.get(pos, 7)
        if not b and pos == s.size and nfiles:
            return OK, L(f"RAR4, {nfiles} files, header CRCs ok (no end block)",
                         f"RAR4, {nfiles} dosya, başlık CRC'leri tamam (son blok yok)")
        if len(b) < 7:
            _cut(anchored, L("file ends in the middle of a block header", "blok başlığının ortasında dosya bitiyor"))
        crc, typ, flags, hsize = struct.unpack("<HBHH", b)
        if hsize < 7 or not 0x72 <= typ <= 0x7B:
            _fail(anchored, L(f"offset {pos}: invalid block", f"ofset {pos}: geçersiz blok"))
        hdr = s.get(pos, hsize)
        if len(hdr) < hsize:
            _cut(anchored, L("file ends in the middle of a block header", "blok başlığının ortasında dosya bitiyor"))
        if zlib.crc32(hdr[2:]) & 0xFFFF != crc:
            if anchored or (typ == 0x73 and 13 <= hsize <= 64):
                _corrupt(L(f"offset {pos}: block header CRC error", f"ofset {pos}: blok başlığı CRC hatası"))
            _unrec(L("CRC of the first header does not match", "ilk başlığın CRC'si tutmuyor"))
        anchored = True
        add = 0
        if (typ == 0x74 or flags & 0x8000) and hsize >= 11:
            add = _u32le(hdr, 7)
            if typ == 0x74 and flags & 0x100 and hsize >= 36:
                add += _u32le(hdr, 32) << 32
        if typ == 0x73 and flags & 0x80:
            return OK, L("headers are encrypted; only the first header was checked",
                         "başlıklar şifreli; yalnızca ilk başlık denetlendi")
        if typ == 0x74:
            nfiles += 1
        if typ == 0x7B:
            return OK, L(f"RAR4, {nfiles} files, header CRCs ok (data CRCs cannot be checked without extracting)",
                         f"RAR4, {nfiles} dosya, başlık CRC'leri tamam (veri CRC'leri açılmadan denetlenemez)")
        pos += hsize + add
        if pos > s.size:
            _trunc(L(f"data of file {nfiles} runs past the end of the file",
                     f"{nfiles}. dosyanın verisi dosya sonunu aşıyor"))
        s.tick()


def check_rar(s: Src):
    h = s.get(0, 8)
    if h[:7] == b"Rar!\x1a\x07\x00":
        return _rar4(s)
    if h == b"Rar!\x1a\x07\x01\x00":
        return _rar5(s)
    if h[:6] == b"Rar!\x1a\x07":
        raise Verdict(UNSUP, L("unknown RAR version", "bilinmeyen RAR sürümü"))
    _corrupt(L("no RAR signature", "RAR imzası yok"))


SEVENZ = b"7z\xbc\xaf\x27\x1c"


def check_7z(s: Src):
    h = s.get(0, 32)
    if h[:6] != SEVENZ:
        _corrupt(L("no 7z signature", "7z imzası yok"))
    if len(h) < 32:
        _trunc(L("7z header missing", "7z başlığı eksik"))
    scrc = _u32le(h, 8)
    nho, nhs, nhcrc = struct.unpack_from("<QQI", h, 12)
    if h[8:32] == bytes(24) and h[6] == 0:
        _trunc(L("archive not finished (header never written)",
                 "arşiv tamamlanmamış (başlık yazılmamış)"))   # 7-Zip fills the start header in last
    if zlib.crc32(h[12:32]) != scrc:
        if h[0x06] == 0 and h[0x07] <= 10:
            _corrupt(L("start header CRC error", "başlangıç başlığı CRC hatası"))
        _unrec(L("start header not recognized", "başlangıç başlığı tanınmadı"))
    if nho == 0 and nhs == 0:
        if s.size > 32:
            _trunc(L("archive not finished (header never written)", "arşiv tamamlanmamış (başlık yazılmamış)"))
        return OK, L("empty archive", "boş arşiv")
    end = 32 + nho + nhs
    if end > s.size:
        _trunc(L(f"end of the archive (header) missing ({end - s.size} bytes)",
                 f"arşivin sonu (başlık) eksik ({end - s.size} bayt)"))
    notes = [] if end == s.size else [L(f"{s.size - end} extra bytes at the end", f"sonda {s.size - end} bayt ek veri")]
    if nhs > (256 << 20):
        return OK, "; ".join([L("start header ok, end header too large (CRC skipped)",
                                "başlangıç başlığı tamam, son başlık çok büyük (CRC atlandı)")] + notes)
    if s.crc32(32 + nho, nhs) != nhcrc:
        _corrupt(L("end header CRC error", "son başlık CRC hatası"))
    if s.get(32 + nho, 1) not in (b"\x01", b"\x17"):
        _corrupt(L("invalid end header type", "son başlık türü geçersiz"))
    return OK, "; ".join([L("header CRCs ok (data CRCs cannot be checked without extracting)",
                            "başlık CRC'leri tamam (veri CRC'leri açılmadan denetlenemez)")] + notes)


# --------------------------------------------------------------------------- MP3

_BR = {
    (True, 3): [0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448],
    (True, 2): [0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384],
    (True, 1): [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320],
    (False, 3): [0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256],
    (False, 2): [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160],
    (False, 1): [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160],
}
_SR = {3: (44100, 48000, 32000), 2: (22050, 24000, 16000), 0: (11025, 12000, 8000)}
SYNC_RX = re.compile(rb"\xff[\xe0-\xff]")


def _mp3_hdr(b: bytes):
    if len(b) < 4 or b[0] != 0xFF or b[1] & 0xE0 != 0xE0:
        return None
    ver, lay = (b[1] >> 3) & 3, (b[1] >> 1) & 3
    bri, sri, pad = b[2] >> 4, (b[2] >> 2) & 3, (b[2] >> 1) & 1
    if ver == 1 or lay == 0 or bri in (0, 15) or sri == 3 or b[3] & 3 == 2:
        return None
    sr, br = _SR[ver][sri], _BR[(ver == 3, lay)][bri] * 1000
    if lay == 3:
        fl = (12 * br // sr + pad) * 4
    elif lay == 2 or ver == 3:
        fl = 144 * br // sr + pad
    else:
        fl = 72 * br // sr + pad
    return (ver, lay, sri), fl


def _mp3_run(s: Src, p: int, key, need: int):
    """Stream parameters if `need` consistent frames start at p (fewer if the file ends exactly)."""
    for i in range(need):
        if p == s.size and i >= 2:
            return key
        r = _mp3_hdr(s.get(p, 4))
        if not r or (key and r[0] != key):
            return None
        key = r[0]
        p += r[1]
    return key


def _id3v2_len(h: bytes):
    if len(h) == 10 and h[:3] == b"ID3" and h[3] in (2, 3, 4) and all(x < 0x80 for x in h[6:10]):
        return ((h[6] << 21) | (h[7] << 14) | (h[8] << 7) | h[9]) + 10 + (10 if h[5] & 0x10 else 0)
    return None


def _mp3_resync(s: Src, p: int, key):
    pos = p + 1
    while pos < s.size:
        win = s._read(pos, WINDOW + 4)
        for m in SYNC_RX.finditer(win):
            q = pos + m.start()
            k = _mp3_run(s, q, key, 3) or _mp3_run(s, q, None, 4)
            if k:
                return q, k
        pos += WINDOW
    return None, None


def _mp3_vbr_frames(b: bytes):
    """Audio frame count from a Xing/Info or VBRI header in the first frame, else None."""
    if len(b) < 4:
        return None
    mono = b[3] >> 6 == 3
    xo = (21 if mono else 36) if (b[1] >> 3) & 3 == 3 else (13 if mono else 21)
    if b[xo:xo + 4] in (b"Xing", b"Info") and len(b) >= xo + 12 and _u32be(b, xo + 4) & 1:
        return _u32be(b, xo + 8)
    if b[36:40] == b"VBRI" and len(b) >= 54:
        return _u32be(b, 50)
    return None


def check_mp3(s: Src):
    pos, notes = 0, []
    while True:
        tl = _id3v2_len(s.get(pos, 10))
        if tl is None:
            break
        if pos + tl > s.size:
            _trunc(L("ID3 tag runs past the end of the file", "ID3 etiketi dosya sonunu aşıyor"))
        pos += tl
    start = key = None
    win = s.get(pos, 65536 + 4)
    for m in SYNC_RX.finditer(win):
        q = pos + m.start()
        key = _mp3_run(s, q, None, 4)
        if key:
            start = q
            break
    if start is None:
        _unrec(L("no MPEG audio frame found", "MPEG ses karesi bulunamadı"))
    if start - pos > 0:
        notes.append(L(f"{start - pos} bytes of padding before the first frame",
                       f"ilk kareden önce {start - pos} bayt dolgu"))
    vbr = _mp3_vbr_frames(s.get(start, 64))
    p, frames, gaps, tail_junk, changes = start, 0, [], 0, 0
    while p < s.size:
        r = _mp3_hdr(s.get(p, 4))
        if r and r[0] == key:
            if p + r[1] > s.size:
                notes.append(L("last frame incomplete", "son kare eksik"))
                break
            p += r[1]
            frames += 1
            continue
        t = s.get(p, 32)
        if t[:3] == b"TAG" and p + 128 <= s.size:
            p += 128
            continue
        tl = _id3v2_len(t[:10])
        if tl:
            p += tl
            continue
        if t[:8] == b"APETAGEX":
            p += 32 + (_u32le(t, 12) if len(t) >= 24 and _u32le(t, 20) & (1 << 29) else 0)
            continue
        q, k = _mp3_resync(s, p, key)
        if q is None:
            tail = s.get(p, min(s.size - p, 1 << 20))
            if not (b"APETAGEX" in tail or b"LYRICSBEGIN" in tail or tail.startswith(b"TAG")
                    or tail[-128:-125] == b"TAG"):
                tail_junk = s.size - p
            break
        gaps.append((p, q - p))
        changes += k != key
        p, key = q, k
    big = [g for g in gaps if g[1] >= 4096]
    if big:
        _corrupt(L(f"non-audio data in {len(big)} places (total {_kb(sum(g[1] for g in big))}, first offset "
                   f"{big[0][0]}): foreign data mixed in",
                   f"{len(big)} yerde ses dışı veri (toplam {_kb(sum(g[1] for g in big))}, ilk ofset {big[0][0]}): "
                   "içine başka veri karışmış"))
    if tail_junk >= 4096:
        _corrupt(L(f"{_kb(tail_junk)} of non-audio data at the end", f"sonda {_kb(tail_junk)} ses dışı veri"))
    # A cut at a cluster boundary followed by another song resyncs within one frame, so even a small sync loss
    # may hide foreign audio; a different sample rate or MPEG version after it certainly does.
    if changes:
        _corrupt(L(f"the audio stream changes format in {changes} places: another recording is mixed in",
                   f"ses akışı {changes} yerde biçim değiştiriyor: içine başka bir kayıt karışmış"))
    if gaps:
        _corrupt(L(f"audio breaks in {len(gaps)} places (first offset {gaps[0][0]}): data may be mixed in",
                   f"ses {len(gaps)} yerde kopuyor (ilk ofset {gaps[0][0]}): içine başka veri karışmış olabilir"))
    if vbr is not None:
        audio = frames - 1                                   # the Xing/Info/VBRI frame itself carries no audio
        if audio > vbr + 1:
            _corrupt(L(f"{audio - vbr} more frames than the header says ({vbr}): another recording appended",
                       f"başlığın söylediğinden ({vbr}) {audio - vbr} kare fazla: sonuna başka kayıt eklenmiş"))
        if audio < vbr - 1:
            _trunc(L(f"{audio} of {vbr} frames present", f"{vbr} karenin {audio} tanesi var"))
    if tail_junk:
        notes.append(L(f"{tail_junk} extra bytes at the end", f"sonda {tail_junk} bayt ek veri"))
    return OK, "; ".join([L(f"{frames} MPEG audio frames", f"{frames} MPEG ses karesi")] + notes)


# --------------------------------------------------------------------------- ISO BMFF (mp4/mov/3gp/m4a/heic)

BMFF_TOP = {b"ftyp", b"moov", b"mdat", b"free", b"skip", b"wide", b"pnot", b"uuid", b"meta", b"moof", b"mfra",
            b"sidx", b"styp", b"pdin", b"junk", b"PICT", b"prfl", b"ssix", b"prft", b"emsg", b"udta", b"mvex",
            b"Xtra", b"beam", b"abst", b"afra", b"jP  ", b"jp2h", b"jp2c", b"iinf", b"iloc", b"idat", b"ftyq"}
BMFF_CONTAINERS = {b"moov", b"trak", b"mdia", b"minf", b"stbl", b"edts", b"dinf", b"mvex", b"moof", b"traf"}
HEIF_BRANDS = {b"heic", b"heix", b"hevc", b"hevx", b"mif1", b"msf1", b"avif", b"avis", b"heim", b"heis", b"avci",
               b"MiHE", b"jxl "}


def _bmff_moov(s: Src, start: int, end: int):
    if end - start > (64 << 20):
        return L("moov too large, inner structure skipped", "moov çok büyük, iç yapı atlandı")
    data = s.get(start, end - start)
    st = {"mvhd": False, "trak": 0, "maxoff": 0}

    def walk(off, stop, depth):
        while off < stop:
            if stop - off < 8:
                if data[off:stop].count(0) == stop - off:
                    return
                _corrupt(L("incomplete box inside moov", "moov içinde yarım kutu"))
            sz, typ = struct.unpack_from(">I4s", data, off)
            hl = 8
            if sz == 1:
                if stop - off < 16:
                    _corrupt(L("incomplete box inside moov", "moov içinde yarım kutu"))
                sz, hl = struct.unpack_from(">Q", data, off + 8)[0], 16
            elif sz == 0:
                if stop - off >= 4 and depth > 0 and data[off:off + 4] == b"\0\0\0\0":
                    return          # QuickTime terminator
                sz = stop - off
            if sz < hl or off + sz > stop:
                _corrupt(L(f"box '{typ.decode('latin-1')}' overflows inside moov (broken)",
                           f"moov içinde '{typ.decode('latin-1')}' kutusu taşıyor (bozuk)"))
            if not _printable4(typ) and typ[:1] != b"\xa9":
                _corrupt(L("invalid box type inside moov", "moov içinde geçersiz kutu türü"))
            if typ == b"mvhd":
                st["mvhd"] = True
            elif typ == b"trak":
                st["trak"] += 1
            if typ in BMFF_CONTAINERS and depth < 12:
                walk(off + hl, off + sz, depth + 1)
            elif typ in (b"stco", b"co64") and sz >= hl + 8:
                n = _u32be(data, off + hl + 4)
                w = 4 if typ == b"stco" else 8
                if hl + 8 + n * w > sz:
                    _corrupt(L(f"{typ.decode()} table is larger than its box",
                               f"{typ.decode()} tablosu kutusundan büyük"))
                if n:
                    a = array("I" if w == 4 else "Q", data[off + hl + 8:off + hl + 8 + n * w])
                    if sys.byteorder == "little":
                        a.byteswap()
                    st["maxoff"] = max(st["maxoff"], max(a))
            off += sz
    walk(0, len(data), 0)
    if not st["mvhd"]:
        _corrupt(L("no mvhd box", "mvhd kutusu yok"))
    if st["maxoff"] >= s.size:
        _trunc(L(f"sample data is past the end of the file ({st['maxoff'] - s.size} bytes missing): file is cut short",
                 f"örnek verisi dosya sonunun ötesinde ({st['maxoff'] - s.size} bayt eksik): dosya kesik"))
    return f"{st['trak']} iz"


def check_bmff(s: Src):
    pos, anchored, brand, types, moov, n = 0, False, None, [], None, 0
    while pos < s.size:
        h = s.get(pos, 16)
        if len(h) < 8:
            if anchored and h.count(0) == len(h):
                break
            _cut(anchored, L("incomplete box at the end of the file", "dosya sonunda yarım kutu"))
        sz, typ = struct.unpack(">I4s", h[:8])
        hl = 8
        if sz == 1:
            if len(h) < 16:
                _cut(anchored, L("incomplete box at the end of the file", "dosya sonunda yarım kutu"))
            sz, hl = struct.unpack(">Q", h[8:16])[0], 16
        elif sz == 0:
            sz = s.size - pos
        if not _printable4(typ) or sz < hl:
            _fail(anchored, L(f"offset {pos}: invalid box", f"ofset {pos}: geçersiz kutu"))
        if pos == 0 and typ == b"ftyp":
            brand = s.get(pos + hl, 4)
        elif typ in BMFF_TOP:
            anchored = True
        if pos + sz > s.size:
            _cut(anchored, L(f"box '{typ.decode()}' runs past the end of the file ({pos + sz - s.size} bytes missing)",
                             f"'{typ.decode()}' kutusu dosya sonunu aşıyor ({pos + sz - s.size} bayt eksik)"))
        if typ == b"moov":
            moov = (pos + hl, pos + sz)
        types.append(typ)
        pos += sz
        n += 1
        if n > 200000:
            break
        s.tick()
    if not anchored:
        _unrec(L("no known box after ftyp", "ftyp sonrası tanınan kutu yok"))
    if brand in HEIF_BRANDS:
        if b"meta" not in types:
            _corrupt(L("HEIF/AVIF but no meta box", "HEIF/AVIF ama meta kutusu yok"))
        return OK, L(f"HEIF ({brand.decode('latin-1')}), {n} boxes", f"HEIF ({brand.decode('latin-1')}), {n} kutu")
    if moov is None:
        _trunc(L("no moov box: the recording was not finished or the file is cut short",
                 "moov kutusu yok: kayıt yarım kalmış veya dosya kesik"))
    inner = _bmff_moov(s, *moov)
    if b"mdat" not in types and b"moof" not in types:
        inner += L("; no mdat (data may be in another file)", "; mdat yok (veri başka dosyada olabilir)")
    return OK, L(f"{n} boxes chained to the end of the file, moov ok ({inner})",
                 f"{n} kutu dosya sonuna kadar zincirli, moov tamam ({inner})")


# --------------------------------------------------------------------------- RIFF (avi/wav/webp)

RIFF_IDS = (b"RIFF", b"RIFX", b"RF64", b"BW64")
RIFF_KNOWN = {b"fmt ", b"data", b"LIST", b"JUNK", b"fact", b"bext", b"cue ", b"smpl", b"inst", b"id3 ", b"ID3 ",
              b"PAD ", b"idx1", b"VP8 ", b"VP8L", b"VP8X", b"ALPH", b"ICCP", b"EXIF", b"XMP ", b"ANIM", b"ANMF",
              b"ds64", b"iXML", b"acid", b"strl", b"avih", b"JUNQ", b"anih", b"fram", b"seq ", b"rate"}


def check_riff(s: Src):
    h = s.get(0, 12)
    if h[:4] not in RIFF_IDS:
        _corrupt(L("no RIFF signature", "RIFF imzası yok"))
    if len(h) < 12 or not _printable4(h[8:12]):
        _unrec(L("RIFF header missing", "RIFF başlığı eksik"))
    form = h[8:12]
    base, notes, chunks, anchored, nriff = 0, [], set(), False, 0
    while base < s.size:
        h = s.get(base, 12)
        if base and not (h[:4] == b"RIFF" and len(h) == 12):
            notes.append(L(f"{s.size - base} extra bytes after RIFF", f"RIFF sonrası {s.size - base} bayt ek veri"))
            break
        be = h[:4] == b"RIFX"
        fmt = ">I" if be else "<I"
        rsize = struct.unpack(fmt, h[4:8])[0]
        stream = h[:4] in (b"RF64", b"BW64") or rsize in (0, 0xFFFFFFFF)
        end_decl = s.size if stream else base + 8 + rsize
        limit = min(end_decl, s.size)
        pos = base + 12
        while pos + 8 <= limit:
            c = s.get(pos, 8)
            cid, csz = c[:4], struct.unpack(fmt, c[4:8])[0]
            if not _printable4(cid):
                if anchored and s.size - pos <= 65536 and s.is_zero(pos, s.size - pos):
                    notes.append(L("zero padding at the end", "sonda sıfır dolgu"))
                    pos = limit
                    break
                _fail(anchored, L(f"offset {pos}: invalid sub-chunk", f"ofset {pos}: geçersiz alt parça"))
            if csz == 0xFFFFFFFF or (stream and cid == b"data"):
                csz = limit - pos - 8
            if cid in RIFF_KNOWN or pos + 8 + csz <= s.size:
                anchored = True
            if cid == b"LIST":
                chunks.add(b"LIST:" + s.get(pos + 8, 4))
            chunks.add(cid)
            if pos + 8 + csz > s.size:
                _cut(anchored, L(f"chunk '{cid.decode()}' runs past the end of the file ({pos + 8 + csz - s.size} bytes missing)",
                                 f"'{cid.decode()}' parçası dosya sonunu aşıyor ({pos + 8 + csz - s.size} bayt eksik)"))
            pos += 8 + csz + (csz & 1)
            s.tick()
        if end_decl > s.size:
            _cut(anchored, L(f"RIFF size is {end_decl - s.size} bytes larger than the file: file is cut short",
                             f"RIFF boyutu dosyadan {end_decl - s.size} bayt büyük: dosya kesik"))
        if not anchored:
            _unrec(L("no known sub-chunk", "tanınan alt parça yok"))
        nriff += 1
        base = end_decl + (end_decl & 1 if not stream else 0)
        if stream:
            break
    if form == b"WAVE" and not {b"fmt ", b"data"} <= chunks:
        _corrupt(L("WAV but no fmt/data chunk", "WAV ama fmt/data parçası yok"))
    if form == b"AVI " and not {b"LIST:hdrl", b"LIST:movi"} <= chunks:
        _corrupt(L("AVI but no hdrl/movi list", "AVI ama hdrl/movi listesi yok"))
    if form == b"WEBP" and not chunks & {b"VP8 ", b"VP8L", b"VP8X"}:
        _corrupt(L("WebP but no image chunk", "WebP ama görüntü parçası yok"))
    extra = L(f", {nriff} RIFF sections", f", {nriff} RIFF bölümü") if nriff > 1 else ""
    return OK, "; ".join([L(f"{form.decode('latin-1').strip()}: chunks chained to the end of the file{extra}",
                            f"{form.decode('latin-1').strip()}: parçalar dosya sonuna kadar zincirli{extra}")] + notes)


# --------------------------------------------------------------------------- Matroska / WebM

EBML_L1 = {0x114D9B74, 0x1549A966, 0x1654AE6B, 0x1F43B675, 0x1C53BB6B, 0x1941A469, 0x1043A770, 0x1254C367,
           0xEC, 0xBF}


def _ebml_id(b: bytes, i: int):
    if i >= len(b) or b[i] == 0:
        return None, i
    n = 8 - b[i].bit_length() + 1
    if n > 4 or i + n > len(b):
        return None, i
    return int.from_bytes(b[i:i + n], "big"), i + n


def _ebml_size(b: bytes, i: int):
    if i >= len(b) or b[i] == 0:
        return -1, i
    n = 8 - b[i].bit_length() + 1
    if i + n > len(b):
        return -1, i
    v = b[i] & ((1 << (8 - n)) - 1)
    for c in b[i + 1:i + n]:
        v = (v << 8) | c
    if v == (1 << (7 * n)) - 1:
        return None, i + n          # unknown size
    return v, i + n


def check_ebml(s: Src):
    h = s.get(0, 4096)
    if h[:4] != b"\x1a\x45\xdf\xa3":
        _corrupt(L("no EBML signature", "EBML imzası yok"))
    sz, i = _ebml_size(h, 4)
    if sz is None or sz < 0 or i + sz > len(h):
        _unrec(L("EBML header could not be read", "EBML başlığı okunamadı"))
    hdr_end, doctype, j = i + sz, None, i
    while j < hdr_end:
        eid, j2 = _ebml_id(h, j)
        esz, j3 = _ebml_size(h, j2)
        if eid is None or esz is None or esz < 0:
            break
        if eid == 0x4282:
            doctype = h[j3:j3 + esz].rstrip(b"\0").decode("latin-1")
        j = j3 + esz
    if doctype is None:
        _unrec(L("no EBML DocType", "EBML DocType yok"))
    if doctype not in ("matroska", "webm"):
        raise Verdict(UNSUP, L(f"EBML type '{doctype}': no built-in checker",
                               f"EBML türü '{doctype}': yerleşik denetleyici yok"))
    b = s.get(hdr_end, 16)
    eid, k = _ebml_id(b, 0)
    if eid != 0x18538067:
        _corrupt(L("no Segment element", "Segment öğesi yok"))
    ssz, k = _ebml_size(b, k)
    if ssz is not None and ssz < 0:
        _corrupt(L("Segment size could not be read", "Segment boyutu okunamadı"))
    dstart = hdr_end + k
    seg_end = s.size if ssz is None else dstart + ssz
    pos, nclu, notes = dstart, 0, []
    stop = min(seg_end, s.size)
    while pos < stop:
        b = s.get(pos, 12)
        eid, k = _ebml_id(b, 0)
        esz, k = _ebml_size(b, k)
        if eid is None or esz is not None and esz < 0:
            _corrupt(L(f"offset {pos}: invalid element", f"ofset {pos}: geçersiz öğe"))
        if eid not in EBML_L1:
            if s.size - pos <= 65536 and s.is_zero(pos, s.size - pos):
                notes.append(L("zero padding at the end", "sonda sıfır dolgu"))
                break
            _corrupt(L(f"offset {pos}: unknown top-level element 0x{eid:X}",
                       f"ofset {pos}: bilinmeyen üst düzey öğe 0x{eid:X}"))
        if eid == 0x1F43B675:
            nclu += 1
        if esz is None:
            notes.append(L("element of unknown size (live recording); not walked to the end",
                           "boyutu bilinmeyen öğe (canlı kayıt); sonuna kadar yürünmedi"))
            break
        if pos + k + esz > s.size:
            _trunc(L(f"element runs past the end of the file ({pos + k + esz - s.size} bytes missing): file is cut short",
                     f"öğe dosya sonunu aşıyor ({pos + k + esz - s.size} bayt eksik): dosya kesik"))
        pos += k + esz
        s.tick()
    if seg_end > s.size and not notes:
        _trunc(L(f"Segment is {seg_end - s.size} bytes larger than the file: file is cut short",
                 f"Segment dosyadan {seg_end - s.size} bayt büyük: dosya kesik"))
    if ssz is not None and seg_end < s.size:
        notes.append(L(f"{s.size - seg_end} extra bytes after the Segment",
                       f"Segment sonrası {s.size - seg_end} bayt ek veri"))
    return OK, "; ".join([L(f"{doctype}, {nclu} clusters", f"{doctype}, {nclu} küme")] + notes)


# --------------------------------------------------------------------------- ASF / FLAC / OGG

ASF_HEADER = bytes.fromhex("3026b2758e66cf11a6d900aa0062ce6c")
ASF_DATA = bytes.fromhex("3626b2758e66cf11a6d900aa0062ce6c")


def check_asf(s: Src):
    h = s.get(0, 30)
    if h[:16] != ASF_HEADER:
        _corrupt(L("no ASF signature", "ASF imzası yok"))
    if len(h) < 30:
        _unrec(L("ASF header missing", "ASF başlığı eksik"))
    hsz, nobj = struct.unpack_from("<QI", h, 16)
    if not (30 <= hsz and 0 < nobj < 1000 and h[28] == 1 and h[29] == 2):
        _unrec(L("ASF header object not recognized", "ASF başlık nesnesi tanınmadı"))
    pos, n, data, notes = 0, 0, False, []
    while pos < s.size:
        o = s.get(pos, 24)
        if len(o) < 24:
            if o.count(0) == len(o):
                break
            _trunc(L("incomplete object at the end of the file", "dosya sonunda yarım nesne"))
        osz = struct.unpack_from("<Q", o, 16)[0]
        if o[:16] == ASF_DATA:
            data = True
            if osz == 0:
                notes.append(L("data object size not written (broadcast recording)",
                               "veri nesnesi boyutu yazılmamış (yayın kaydı)"))
                break
        if osz < 24:
            _corrupt(L(f"offset {pos}: invalid object size", f"ofset {pos}: geçersiz nesne boyutu"))
        if pos + osz > s.size:
            _trunc(L(f"object runs past the end of the file ({pos + osz - s.size} bytes missing): file is cut short",
                     f"nesne dosya sonunu aşıyor ({pos + osz - s.size} bayt eksik): dosya kesik"))
        pos += osz
        n += 1
        s.tick()
    if not data:
        _trunc(L("no data object", "veri nesnesi yok"))
    return OK, "; ".join([L(f"{n} objects chained to the end of the file",
                            f"{n} nesne dosya sonuna kadar zincirli")] + notes)


def check_flac(s: Src):
    if s.get(0, 4) != b"fLaC":
        _corrupt(L("no FLAC signature", "FLAC imzası yok"))
    pos, first, n = 4, True, 0
    while True:
        b = s.get(pos, 4)
        if len(b) < 4:
            _cut(not first, L("file ends in a metadata block", "metadata bloğunda dosya bitiyor"))
        last, typ, ln = b[0] >> 7, b[0] & 0x7F, int.from_bytes(b[1:4], "big")
        if first and (typ != 0 or ln != 34):
            _unrec(L("no STREAMINFO block", "STREAMINFO bloğu yok"))
        if typ == 127:
            _corrupt(L("invalid metadata block", "geçersiz metadata bloğu"))
        first = False
        pos += 4 + ln
        n += 1
        if pos > s.size:
            _trunc(L("metadata block runs past the end of the file", "metadata bloğu dosya sonunu aşıyor"))
        if last:
            break
    fr = s.get(pos, 2)
    if len(fr) < 2:
        _trunc(L("no audio data", "ses verisi yok"))
    if fr[0] != 0xFF or fr[1] not in (0xF8, 0xF9):
        _corrupt(L("no audio frame after the metadata", "metadata sonrası ses karesi yok"))
    return OK, L(f"{n} metadata blocks, audio frames start", f"{n} metadata bloğu, ses kareleri başlıyor")


def check_ogg(s: Src):
    pos, pages, anchored, last_type = 0, 0, False, 0
    while pos < s.size:
        h = s.get(pos, 27)
        if len(h) < 27:
            _cut(anchored, L("file ends in a page header", "sayfa başlığında dosya bitiyor"))
        if h[:4] != b"OggS" or h[4] != 0:
            if pos == 0:
                _corrupt(L("no Ogg signature", "Ogg imzası yok"))
            _fail(anchored, L(f"offset {pos}: page header broken", f"ofset {pos}: sayfa başlığı bozuk"))
        if pos == 0:
            if not h[5] & 2:
                _unrec(L("first page is not a stream start", "ilk sayfa akış başı değil"))
            anchored = True
        nseg = h[26]
        segs = s.get(pos + 27, nseg)
        if len(segs) < nseg:
            _trunc(L("file ends in the page table", "sayfa tablosunda dosya bitiyor"))
        nxt = pos + 27 + nseg + sum(segs)
        if nxt > s.size:
            _trunc(L("last page incomplete: file is cut short", "son sayfa eksik: dosya kesik"))
        last_type, pos, pages = h[5], nxt, pages + 1
        s.tick()
    if not last_type & 4:
        _trunc(L(f"no end-of-stream (EOS) page: file is cut short ({pages} pages)",
                 f"akış sonu (EOS) sayfası yok: dosya kesik ({pages} sayfa)"))
    return OK, L(f"{pages} pages chained", f"{pages} sayfa zincirli")


# --------------------------------------------------------------------------- EXE / DLL

def check_pe(s: Src, strict: bool = True):
    h = s.get(0, 64)
    if h[:2] != b"MZ":
        if strict:
            _corrupt(L("no MZ signature", "MZ imzası yok"))
        raise Verdict(UNSUP, L("not a PE file; no checker for this type",
                               "PE dosyası değil; bu tür için denetleyici yok"))
    if len(h) < 64:
        _unrec(L("DOS header missing", "DOS başlığı eksik"))
    lf = _u32le(h, 0x3C)
    if lf < 0x40 or lf + 24 > s.size or lf > (16 << 20):
        _unrec(L("no PE header (may be a DOS program)", "PE başlığı yok (DOS programı olabilir)"))
    p = s.get(lf, 24)
    if p[:2] in (b"NE", b"LE", b"LX"):
        raise Verdict(UNSUP, L(f"16-bit/{p[:2].decode()} executable: not checked",
                               f"16-bit/{p[:2].decode()} yürütülebilir: denetlenmedi"))
    if p[:4] != b"PE\0\0":
        _unrec(L("no PE signature", "PE imzası yok"))
    _machine, nsec, _, _, _, optsz, _ = struct.unpack_from("<HHIIIHH", p, 4)
    if not 0 < nsec <= 96:
        _corrupt(L("invalid section count", "bölüm sayısı geçersiz"))
    opt = s.get(lf + 24, optsz)
    if len(opt) < optsz:
        _trunc(L("optional header missing", "isteğe bağlı başlık eksik"))
    magic = _u16le(opt) if optsz >= 2 else 0
    if magic not in (0x10B, 0x20B, 0x107):
        _corrupt(L("invalid optional header", "isteğe bağlı başlık geçersiz"))
    falign = _u32le(opt, 36) if optsz >= 40 else 512
    dd = 96 if magic != 0x20B else 112
    notes = []
    st = s.get(lf + 24 + optsz, nsec * 40)
    if len(st) < nsec * 40:
        _trunc(L("section table missing", "bölüm tablosu eksik"))
    for i in range(nsec):
        name = st[i * 40:i * 40 + 8].rstrip(b"\0").decode("latin-1")
        rawsz, rawptr = struct.unpack_from("<II", st, i * 40 + 16)
        if rawsz and rawptr:
            if rawptr >= s.size:
                _trunc(L(f"section '{name}' is past the end of the file", f"'{name}' bölümü dosya sonunun ötesinde"))
            if rawptr + rawsz > s.size:
                slack = rawptr + rawsz - s.size
                if slack > max(falign, 4096):
                    _trunc(L(f"section '{name}' incomplete ({slack} bytes)", f"'{name}' bölümü eksik ({slack} bayt)"))
                notes.append(L("last section short by its alignment padding", "son bölüm hizalama payı kadar kısa"))
    if optsz >= dd + 40:
        coff, csz = struct.unpack_from("<II", opt, dd + 32)
        if csz and coff + csz > s.size:
            _trunc(L("digital signature table runs past the end of the file",
                     "dijital imza tablosu dosya sonunu aşıyor"))
    return OK, "; ".join([L(f"PE{'32+' if magic == 0x20B else '32'}, {nsec} sections",
                            f"PE{'32+' if magic == 0x20B else '32'}, {nsec} bölüm")] + notes)


# --------------------------------------------------------------------------- plain text

_CTRL = bytes(list(range(1, 9)) + list(range(0x0E, 0x1A)) + list(range(0x1C, 0x20)) + [0x7F])
_NOT_CTRL = bytes(c for c in range(256) if c not in _CTRL)
BLOCK = 4096


def _text_windows(s: Src):
    if s.size <= TEXT_FULL_LIMIT:
        yield from s.chunks(0, s.size)
        return
    n, w = 32, 4 << 20
    step = (s.size - w) // (n - 1)
    for i in range(n):
        off = (i * step) // BLOCK * BLOCK
        yield off, s._read(off, w)


def check_text(s: Src):
    head = s.get(0, 65536)
    sampled = s.size > TEXT_FULL_LIMIT
    note_s = [L(f"sampled ({s.size // (1 << 20)} MB)", f"örneklendi ({s.size // (1 << 20)} MB)")] if sampled else []
    enc, bom = None, 0
    if head.startswith(b"\xff\xfe\x00\x00"):
        enc, bom = "utf-32-le", 4
    elif head.startswith(b"\x00\x00\xfe\xff"):
        enc, bom = "utf-32-be", 4
    elif head.startswith(b"\xff\xfe"):
        enc, bom = "utf-16-le", 2
    elif head.startswith(b"\xfe\xff"):
        enc, bom = "utf-16-be", 2
    elif len(head) >= 64:
        ev, od, half = head[0::2].count(0), head[1::2].count(0), len(head) // 2
        if od > 0.3 * half and ev < 0.05 * half:
            enc = "utf-16-le"
        elif ev > 0.3 * half and od < 0.05 * half:
            enc = "utf-16-be"
    if enc:
        unit = 4 if enc.startswith("utf-32") else 2
        dec = None
        nul = maxrun = total = 0
        try:
            for off, d in _text_windows(s):
                if off == 0:
                    d = d[bom:]
                if dec is None or sampled:
                    dec = codecs.getincrementaldecoder(enc)("strict")
                    if sampled and off:
                        d = d[(unit - off % unit) % unit:]
                t = dec.decode(d, final=not sampled and off + len(d) + (bom if off == 0 else 0) >= s.size)
                total += len(t)
                nul += t.count("\0")
                if "\0" * 2048 in t:
                    maxrun = 2048
        except UnicodeDecodeError:
            raise Verdict(UNSUP, f"{unrec_prefix()}: " + L(f"{enc} text could not be decoded",
                                                              f"{enc} metin çözülemedi")) from None
        if total and nul == total:
            _corrupt(L("all zeros (no data)", "tamamen sıfır (veri yok)"))
        if maxrun:
            _corrupt(L(f"large zero block inside {enc} text (data loss)",
                       f"{enc} metin içinde büyük sıfır bloğu (veri kaybı)"))
        nul_note = [L(f"{nul} NUL characters", f"{nul} NUL karakter")] if nul else []
        return OK, "; ".join([L(f"text ({enc})", f"metin ({enc})")] + nul_note + note_s)
    zero = binary = text = dirty = 0
    nul_total = 0
    utf8 = codecs.getincrementaldecoder("utf-8")("strict")
    ok8, ok1254, ok857 = True, True, True
    first_bad = None
    for off, d in _text_windows(s):
        for i in range(0, len(d), BLOCK):
            blk = d[i:i + BLOCK]
            if len(blk) < 64 and (i or off):
                continue
            z = blk.count(0)
            nul_total += z
            if z == len(blk):
                zero += 1
                first_bad = first_bad if first_bad is not None else off + i
                continue
            bad = z + len(blk.translate(None, _NOT_CTRL))
            if bad * 20 > len(blk):
                binary += 1
                first_bad = first_bad if first_bad is not None else off + i
            else:
                text += 1
                dirty += bad > 0
        if ok8:
            try:
                if sampled:
                    j = 0
                    while j < 3 and j < len(d) and 0x80 <= d[j] < 0xC0 and off:
                        j += 1
                    codecs.getincrementaldecoder("utf-8")("strict").decode(d[j:], final=False)
                else:
                    utf8.decode(d, final=False)
            except UnicodeDecodeError:
                ok8 = False
        if not ok8 and ok1254:
            try:
                d.decode("cp1254")
            except UnicodeDecodeError:
                ok1254 = False
        if not ok8 and not ok1254 and ok857:
            try:
                d.decode("cp857")
            except UnicodeDecodeError:
                ok857 = False
    n = zero + binary + text
    if n and zero == n:
        _corrupt(L("all zeros (no data)", "tamamen sıfır (veri yok)"))
    enc = "utf-8" if ok8 else "cp1254" if ok1254 else "cp857" if ok857 else L("8-bit, encoding unclear",
                                                                              "8-bit, kodlama belirsiz")
    if zero + binary == 0:
        notes = [L(f"{nul_total} NUL bytes", f"{nul_total} NUL bayt")] if nul_total else []
        if ok8 and not sampled and utf8.getstate()[0]:
            notes.append(L("last character incomplete", "son karakter yarım"))
        return OK, "; ".join([L(f"text ({enc})", f"metin ({enc})")] + notes + note_s)
    if text == 0:
        raise Verdict(UNSUP, L("not text (binary content); no other checker for this type",
                               "metin değil (ikili içerik); bu tür için başka denetleyici yok"))
    if text * 2 >= n:
        what = []
        if zero:
            what.append(L(f"{zero} zero blocks", f"{zero} sıfır blok"))
        if binary:
            what.append(L(f"{binary} binary blocks", f"{binary} ikili blok"))
        _corrupt(L(f"{' and '.join(what)} (4 KB each; first offset {first_bad}) inside the text: data damaged/mixed",
                   f"metin içinde {' ve '.join(what)} (4 KB'lık; ilk ofset {first_bad}): veri bozulmuş/karışmış"))
    raise Verdict(UNSUP, L("mostly binary content; could not be checked as text",
                           "çoğunlukla ikili içerik; metin olarak denetlenemedi"))


# --------------------------------------------------------------------------- dispatch

EXT_MAP = {}
for _names, _chk in (
        ("jpg jpeg jpe jfif", "jpeg"), ("png", "png"), ("gif", "gif"), ("bmp dib", "bmp"),
        ("tif tiff cr2 nef dng arw pef srw sr2 nrw", "tiff"), ("pdf ai", "pdf"),
        ("zip docx docm dotx dotm xlsx xlsm xltx xltm xlsb pptx pptm potx potm ppsx ppsm vsdx thmx odt ods odp odg "
         "odf ott ots otp epub jar apk xpi cbz kmz ipa war ear nupkg whl aar oxps xps 3mf", "zip"),
        ("doc dot xls xlt xla ppt pps pot msg msi mpp vsd pub wps", "ole2"), ("rar", "rar"), ("7z", "7z"),
        ("mp3 mp2", "mp3"), ("mp4 m4v m4a m4b m4p mov qt 3gp 3g2 heic heif avif cr3 f4v", "bmff"),
        ("avi wav webp ani rmi", "riff"), ("mkv webm mka mk3d", "ebml"), ("wmv wma asf", "asf"),
        ("flac", "flac"), ("ogg oga ogv opus spx", "ogg"),
        ("exe dll ocx cpl scr drv efi mui ax", "pe"), ("sys", "pe-lax"),
        ("txt csv tsv log ini inf xml html htm xhtml json md rtf srt sub ssa ass vtt vcf ics nfo bat cmd ps1 sh py "
         "js css sql reg cfg conf yaml yml tex url m3u m3u8 pls svg eml asp aspx php c h cpp hpp java cs vb vbs "
         "lst diz me 1st bas pas", "text")):
    for _e in _names.split():
        EXT_MAP[_e] = _chk
TEXT_ALT_EXT = {"doc", "dot", "xls", "xlt", "ppt", "pps", "pot", "rtf"}
AV_EXT = set("mp3 mp2 m4a m4b mp4 m4v mov qt 3gp 3g2 avi wav mkv webm mka wmv wma asf flv f4v mpg mpeg mpe vob ts "
             "m2ts mts m2t ogg oga ogv opus flac aac ac3 amr aif aiff divx rm rmvb".split())
CHECKER_LABEL = {"jpeg": "JPEG", "png": "PNG", "gif": "GIF", "bmp": "BMP", "tiff": "TIFF", "pdf": "PDF",
                 "zip": "ZIP", "ole2": "OLE2 (Office 97-2003)", "rar": "RAR", "7z": "7z", "mp3": "MP3",
                 "bmff": "MP4/MOV", "riff": "RIFF (AVI/WAV/WebP)", "ebml": "MKV/WebM", "asf": "ASF (WMV/WMA)",
                 "flac": "FLAC", "ogg": "Ogg", "pe": "EXE/DLL", "pe-lax": "EXE/DLL", "text": "metin",
                 "mpegts": "MPEG-TS", "mpegps": "MPEG-PS"}


def _label(name) -> str:
    """Human-readable checker name in the current language."""
    if name == "text":
        return L("text", "metin")
    return CHECKER_LABEL.get(name, name)


def detect(head: bytes, ext: str = "") -> str | None:
    """Checker by magic bytes (weak magics need a second confirmation)."""
    if head[:3] == b"\xff\xd8\xff":
        return "jpeg"
    if head[:8] == PNG_SIG:
        return "png"
    if head[:6] in (b"GIF87a", b"GIF89a"):
        return "gif"
    if head[:4] in (b"II*\0", b"MM\0*", b"II+\0", b"MM\0+"):
        return "tiff"
    if head[:8] == OLE_SIG:
        return "ole2"
    if head[:6] == b"Rar!\x1a\x07":
        return "rar"
    if head[:6] == SEVENZ:
        return "7z"
    if head[:5] == b"%PDF-" or (b"%PDF-" in head[:1024] and EXT_MAP.get(ext) in (None, "pdf")):
        return "pdf"
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return "zip"
    if head[:4] == b"\x1a\x45\xdf\xa3":
        return "ebml"
    if head[:4] == b"fLaC":
        return "flac"
    if head[:4] == b"OggS":
        return "ogg"
    if head[:16] == ASF_HEADER:
        return "asf"
    if head[:4] in RIFF_IDS and len(head) >= 12 and _printable4(head[8:12]):
        return "riff"
    if head[4:8] == b"ftyp" or (head[4:8] in (b"moov", b"mdat", b"wide", b"free", b"skip", b"pnot")
                                and EXT_MAP.get(ext) == "bmff"):
        return "bmff"
    if _id3v2_len(head[:10]) is not None:
        return "mp3"
    if head[:2] == b"BM" and len(head) >= 18 and _u32le(head, 14) in DIB_SIZES:
        return "bmp"
    if head[:2] == b"MZ" and len(head) >= 64:
        lf = _u32le(head, 0x3C)
        if 0x40 <= lf <= len(head) - 4 and head[lf:lf + 4] == b"PE\0\0":
            return "pe"
    if EXT_MAP.get(ext) != "text":
        if len(head) >= 565 and all(head[i] == 0x47 for i in (0, 188, 376, 564)):
            return "mpegts"
        if len(head) >= 773 and all(head[i] == 0x47 for i in (4, 196, 388, 580, 772)):
            return "mpegts"
    if head[:4] == b"\x00\x00\x01\xba":
        return "mpegps"
    if head[:3] == b"\xef\xbb\xbf" or head[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return "text"
    return None


def _run_checker(name: str, s: Src, ext: str):
    if name == "zip":
        return check_zip(s, ext)
    if name == "ole2":
        return check_ole(s, ext)
    if name == "pe-lax":
        return check_pe(s, strict=False)
    return CHECKERS[name](s)


CHECKERS = {"jpeg": check_jpeg, "png": check_png, "gif": check_gif, "bmp": check_bmp, "tiff": check_tiff,
            "pdf": check_pdf, "zip": check_zip, "ole2": check_ole, "rar": check_rar, "7z": check_7z,
            "mp3": check_mp3, "bmff": check_bmff, "riff": check_riff, "ebml": check_ebml, "asf": check_asf,
            "flac": check_flac, "ogg": check_ogg, "pe": check_pe, "text": check_text}
# formats whose content must start with their magic: missing magic (ext route) is damage
STRICT = {"jpeg", "png", "gif", "bmp", "tiff", "pdf", "zip", "ole2", "rar", "7z", "bmff", "riff", "ebml", "asf",
          "flac", "ogg", "pe"}


# --------------------------------------------------------------------------- external second opinion

def find_tools(external: bool | None = None) -> dict:
    if external is None:
        external = os.environ.get("NTFSRECON_NO_EXTERNAL", "") in ("", "0")
    if not external:
        return {}
    return {k: p for k in ("ffprobe", "pdfinfo") if (p := shutil.which(k))}


def _ffprobe(exe: str, path: str):
    try:
        r = subprocess.run([exe, "-v", "error", "-show_entries", "format=format_name,duration", "-of", "json",
                            "file:" + path], capture_output=True, timeout=EXT_TIMEOUT, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return None, L("ffprobe: timed out", "ffprobe: zaman aşımı")
    except OSError as e:
        return None, L(f"ffprobe could not be run: {e}", f"ffprobe çalıştırılamadı: {e}")
    err = r.stderr.decode("utf-8", "replace").strip().splitlines()
    try:
        fmt = json.loads(r.stdout.decode("utf-8", "replace") or "{}").get("format", {})
    except ValueError:
        fmt = {}
    if r.returncode == 0 and not err and fmt.get("duration"):
        try:
            dur = float(fmt["duration"])
        except ValueError:
            dur = 0.0
        return True, L(f"ffprobe: ok ({fmt.get('format_name', '?')}, {dur:.1f} s)",
                       f"ffprobe: tamam ({fmt.get('format_name', '?')}, {dur:.1f} sn)")
    msg = _tool_msg(err[-1] if err else L(f"exit code {r.returncode}", f"çıkış kodu {r.returncode}"), path)
    kind = (L("warning", "uyarı") if r.returncode == 0 else L("ERROR", "HATA"))
    return False, f"ffprobe: {kind}: {msg}"


def _tool_msg(msg: str, path: str) -> str:
    msg = msg.replace("file:" + path, "").replace(path, "").lstrip(": ")
    return re.sub(r"\[(\w+) @ 0x[0-9a-fA-F]+\] ", r"[\1] ", msg)[:160]


def _pdfinfo(exe: str, path: str):
    try:
        r = subprocess.run([exe, path], capture_output=True, timeout=EXT_TIMEOUT, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return None, L("pdfinfo: timed out", "pdfinfo: zaman aşımı")
    except OSError as e:
        return None, L(f"pdfinfo could not be run: {e}", f"pdfinfo çalıştırılamadı: {e}")
    out = r.stdout.decode("utf-8", "replace")
    err = r.stderr.decode("utf-8", "replace").strip().splitlines()
    if r.returncode == 0:
        m = re.search(r"^Pages:\s+(\d+)", out, re.M)
        pages = m.group(1) if m else "?"
        warn = L(f", warning: {err[-1][:100]}", f", uyarı: {err[-1][:100]}") if err else ""
        return True, L(f"pdfinfo: ok ({pages} pages)", f"pdfinfo: tamam ({pages} sayfa)") + warn
    msg = _tool_msg(err[-1] if err else L(f"exit code {r.returncode}", f"çıkış kodu {r.returncode}"), path)
    if "password" in msg.lower():
        return None, L("pdfinfo: password protected", "pdfinfo: parola korumalı")
    return False, f"pdfinfo: {L('ERROR', 'HATA')}: {msg}"


# --------------------------------------------------------------------------- one file

def check_file(path: str, ext: str = "", manifest_status: str = "", manifest_size: str = "",
               tools: dict | None = None) -> tuple:
    """-> (size, check, detail, checker).  Never raises for problems with the file itself."""
    ext = (ext or os.path.splitext(path)[1].lstrip(".")).lower()
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return "", MISSING, L("file is not on disk", "dosya diskte yok"), ""
    except OSError as e:
        return "", MISSING, L(f"not accessible: {e.strerror or e}", f"erişilemedi: {e.strerror or e}"), ""
    if not os.path.isfile(path):
        return "", MISSING, L("not a regular file", "normal dosya değil"), ""
    size = st.st_size
    notes = []
    if manifest_size and str(manifest_size).isdigit() and int(manifest_size) != size:
        notes.append(L(f"manifest size {manifest_size}, on disk {size}",
                       f"manifest boyutu {manifest_size}, diskte {size}"))
    if size == 0:
        return size, EMPTY, "; ".join([L("0 bytes", "0 bayt")] + notes), ""
    if manifest_status == "ENCRYPTED":
        return size, UNSUP, "; ".join([L("EFS encrypted: raw (encrypted) data, content cannot be checked",
                                         "EFS ile şifreli: ham (şifreli) veri, içerik denetlenemez")] + notes), "none"
    budget = min(MAX_SECONDS, BASE_SECONDS + size / RATE)
    checker, res, detail, name = "none", UNSUP, "", None
    try:
        s = Src(path, budget)
    except OSError as e:
        return size, UNSUP, L(f"could not be read: {e.strerror or e}", f"okunamadı: {e.strerror or e}"), ""
    try:
        head = s.get(0, 4096)
        name = detect(head, ext)
        via_ext = name is None
        if via_ext:
            name = EXT_MAP.get(ext)
            if name == "ole2" and ext in TEXT_ALT_EXT and b"\0" not in head:
                name = "text"
                notes.append(L("Office extension but text/HTML content", "Office uzantılı ama metin/HTML içerik"))
        elif EXT_MAP.get(ext, name) not in (name, "pe-lax") and not (name == "text" and ext in TEXT_ALT_EXT):
            notes.append(L(f"content {_label(name)}, extension .{ext}", f"içerik {_label(name)}, uzantı .{ext}"))
        if name in ("mpegts", "mpegps"):
            checker, res, detail = "none", UNSUP, _label(name) + L(": no built-in checker",
                                                                    ": yerleşik denetleyici yok")
        elif name is None:
            checker, res, detail = "none", UNSUP, L("no checker for this type", "bu tür için denetleyici yok")
            if head.count(0) == len(head):
                detail += L("; the start of the file is all zeros", "; dosyanın başı sıfırlarla dolu")
        else:
            checker = "pe" if name == "pe-lax" else name
            if via_ext and name in STRICT and head.count(0) == len(head):
                raise Verdict(CORRUPT, L("the start of the file is all zeros (no data)",
                                         "dosyanın başı sıfırlarla dolu (veri yok)"))
            res, detail = _run_checker(name, s, ext)
    except Verdict as v:
        res, detail = v.result, v.detail
    except Timeout:
        res, detail = UNSUP, L(f"timed out ({budget:.0f} s): check could not finish",
                               f"zaman aşımı ({budget:.0f} sn): denetim tamamlanamadı")
    except MemoryError:
        res, detail = UNSUP, L("out of memory: check could not finish", "bellek yetmedi: denetim tamamlanamadı")
    except OSError as e:
        res, detail = UNSUP, L(f"read error: {e.strerror or e}", f"okuma hatası: {e.strerror or e}")
    except Exception as e:  # noqa: BLE001 - a checker bug must never call a file corrupt
        res, detail = UNSUP, L(f"checker error: {type(e).__name__}: {str(e)[:120]}",
                               f"denetleyici hatası: {type(e).__name__}: {str(e)[:120]}")
    finally:
        s.close()
    tools = tools or {}
    ext_kind = None
    if tools.get("ffprobe") and (ext in AV_EXT or checker in ("mp3", "bmff", "ebml", "asf", "flac", "ogg")
                                 or name in ("mpegts", "mpegps")) and not (checker == "bmff" and "HEIF" in detail):
        ext_kind, (ok2, d2) = "ffprobe", _ffprobe(tools["ffprobe"], path)
    elif tools.get("pdfinfo") and (checker == "pdf" or ext == "pdf"):
        ext_kind, (ok2, d2) = "pdfinfo", _pdfinfo(tools["pdfinfo"], path)
    if ext_kind:
        notes.append(d2)
        if ok2 and res == UNSUP and checker == "none":
            res, checker = OK, ext_kind          # only a type we cannot check ourselves is upgraded
        else:
            checker = f"{checker}+{ext_kind}"
    return size, res, "; ".join(x for x in [detail] + notes if x), checker


# --------------------------------------------------------------------------- orchestration

def _key(source: str, path: str) -> int:
    return int.from_bytes(hashlib.blake2b(f"{source}\0{path}".encode("utf-8", "surrogateescape"),
                                          digest_size=8).digest(), "big")


def _open_csv(path: str, mode: str = "r"):
    return open(path, mode, encoding="utf-8", errors="surrogateescape", newline="")


def _repair_tail(path: str) -> None:
    """Drop a half-written last line (crash during append)."""
    with open(path, "rb+") as f:
        f.seek(0, 2)
        end = f.tell()
        if end == 0:
            return
        f.seek(end - 1)
        if f.read(1) == b"\n":
            return
        back = min(end, 1 << 20)
        f.seek(end - back)
        tail = f.read(back)
        i = tail.rfind(b"\n")
        f.truncate(end - back + i + 1 if i >= 0 else 0)


# Raise a checker's number when its rules change: on the next run, rows it wrote earlier are checked again.
CHECKER_REV = {"jpeg": 2, "mp3": 2}      # 2: empty DHT is legal; spliced MP3s are corrupt (v1.25)
REVS = "validation.revs.json"


def _drop_outdated(vpath: str, log) -> int:
    """Remove rows of checkers whose rules changed since validation.csv was written, so they are redone."""
    rpath = os.path.join(os.path.dirname(vpath), REVS)
    try:
        with open(rpath, encoding="utf-8") as f:
            old = json.load(f)
    except (OSError, ValueError):
        old = {}
    stale = {k for k, v in CHECKER_REV.items() if int(old.get(k, 1)) < v}
    dropped = 0
    if stale and os.path.exists(vpath):
        _repair_tail(vpath)
        tmp = vpath + ".tmp"
        with _open_csv(vpath) as f, _open_csv(tmp, "w") as o:
            r = csv.DictReader(f)
            w = csv.DictWriter(o, r.fieldnames or VFIELDS)
            w.writeheader()
            for row in r:
                if (row.get("checker") or "").split("+")[0] in stale:
                    dropped += 1
                    continue
                w.writerow(row)
        os.replace(tmp, vpath)
        if dropped:
            log(L(f"Checking {dropped:,} files again with updated rules ({', '.join(sorted(stale))}).",
                  f"{dropped:,} dosya güncellenen kurallarla yeniden denetlenecek ({', '.join(sorted(stale))})."))
    with open(rpath + ".tmp", "w", encoding="utf-8") as f:
        json.dump(CHECKER_REV, f)
    os.replace(rpath + ".tmp", rpath)
    return dropped


def _read_done(vpath: str) -> set:
    done = set()
    if not os.path.exists(vpath):
        return done
    _repair_tail(vpath)
    try:
        with _open_csv(vpath) as f:
            for r in csv.DictReader(f):
                if r.get("path") is not None:
                    done.add(_key(r.get("source") or "", r["path"]))
    except (OSError, csv.Error):
        pass
    return done


def manifests(out_dir: str) -> list[tuple[str, str]]:
    """(tag, path) of every named-file manifest in OUT."""
    res = []
    for fn in sorted(os.listdir(out_dir)):
        if fn.startswith("VOL") and fn.endswith(".manifest.csv"):
            res.append((fn[:-len(".manifest.csv")], os.path.join(out_dir, fn)))
    return res


def _ext_of(path: str) -> str:
    return os.path.splitext(path)[1].lstrip(".").lower()


def iter_tasks(out_dir: str, done: set | None = None, stats: Counter | None = None):
    """(source, relpath, ext, manifest_status, manifest_size) for every written file, streamed."""
    done = done or set()
    stats = stats if stats is not None else Counter()
    csv.field_size_limit(1 << 30)
    for tag, mpath in manifests(out_dir):
        with _open_csv(mpath) as f:
            for r in csv.DictReader(f):
                st = r.get("status") or ""
                if st in SKIP_STATUSES or r.get("is_dir") == "1" or not r.get("path"):
                    continue
                rel = f"{tag}/{r['path']}"
                if done and _key("named", rel) in done:
                    stats["resumed_skip"] += 1
                    continue
                yield "named", rel, _ext_of(r["path"]), st, r.get("size") or ""
    kp = os.path.join(out_dir, "CARVED.manifest.csv")
    if os.path.exists(kp):
        with _open_csv(kp) as f:
            for r in csv.DictReader(f):
                if r.get("status") != "KEPT" or not r.get("path"):
                    continue
                if done and _key("carved", r["path"]) in done:
                    stats["resumed_skip"] += 1
                    continue
                ext = (r.get("ext") or _ext_of(r["path"])).lower().lstrip(".")
                yield "carved", r["path"], ext, "KEPT", r.get("size") or ""


def run_batch(out_dir: str, batch: list, tools: dict) -> list[dict]:
    rows = []
    crash = os.environ.get("NTFSRECON_TEST_CRASH_ON")      # test hook: simulate a worker killed on this file
    for source, rel, ext, mst, msz in batch:
        if crash and rel.endswith(crash):
            os._exit(9)
        size, res, detail, checker = check_file(os.path.join(out_dir, rel), ext, mst, msz, tools)
        rows.append(dict(source=source, path=rel, ext=ext, size=size, manifest_status=mst, check=res,
                         detail=detail, checker=checker))
    return rows


def _batches(tasks):
    batch, nbytes = [], 0
    for t in tasks:
        sz = int(t[4]) if str(t[4]).isdigit() else 0
        if batch and (len(batch) >= BATCH_FILES or nbytes + sz > BATCH_BYTES):
            yield batch
            batch, nbytes = [], 0
        batch.append(t)
        nbytes += sz
    if batch:
        yield batch


def summarize(out_dir: str, extra: dict | None = None) -> dict:
    """Aggregate OUT/validation.csv (streamed) and write OUT/validation.summary.json."""
    vpath = os.path.join(out_dir, "validation.csv")
    by_check, by_source = Counter(), defaultdict(Counter)
    by_status, by_checker = defaultdict(Counter), defaultdict(Counter)
    by_ext = defaultdict(Counter)
    files = nbytes = unrec = timeouts = 0
    if os.path.exists(vpath):
        csv.field_size_limit(1 << 30)
        with _open_csv(vpath) as f:
            for r in csv.DictReader(f):
                c = r.get("check") or ""
                files += 1
                sz = int(r["size"]) if (r.get("size") or "").isdigit() else 0
                nbytes += sz
                by_check[c] += 1
                by_source[r.get("source") or ""][c] += 1
                by_status[r.get("manifest_status") or ""][c] += 1
                by_checker[(r.get("checker") or "").split("+")[0] or "-"][c] += 1
                e = by_ext[r.get("ext") or ""]
                e["count"] += 1
                e["bytes"] += sz
                e[c] += 1
                d = r.get("detail") or ""
                if c == UNSUP and d.startswith(UNREC_PREFIXES):
                    unrec += 1
                if c == UNSUP and d.startswith(TIMEOUT_PREFIXES):
                    timeouts += 1
    top_ext = dict(sorted(by_ext.items(), key=lambda kv: -kv[1]["count"])[:200])
    summary = dict(generated=time.strftime("%Y-%m-%dT%H:%M:%S"), files=files, bytes=nbytes,
                   by_check={k: by_check.get(k, 0) for k in RESULTS},
                   by_source={k: dict(v) for k, v in by_source.items()},
                   by_manifest_status={k: dict(v) for k, v in by_status.items()},
                   by_checker={k: dict(v) for k, v in by_checker.items()},
                   by_ext={k: dict(v) for k, v in top_ext.items()},
                   unrecognized=unrec, timeouts=timeouts)
    if extra:
        summary.update(extra)
    tmp = os.path.join(out_dir, "validation.summary.json.tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=1, ensure_ascii=False)
    os.replace(tmp, os.path.join(out_dir, "validation.summary.json"))
    return summary


def validate(out_dir: str, verbose=True, workers: int | None = None, external: bool | None = None) -> dict:
    """Check every written file of an extraction output dir.  Resumable: paths already in validation.csv are
    skipped.  `external=False` (or NTFSRECON_NO_EXTERNAL=1) disables ffprobe/pdfinfo."""
    log = (lambda *a: print(*a, file=sys.stderr)) if verbose else (lambda *a: None)
    out_dir = os.path.abspath(out_dir)
    vpath = os.path.join(out_dir, "validation.csv")
    _drop_outdated(vpath, log)
    done = _read_done(vpath)
    tools = find_tools(external)
    workers = max(1, workers or min(8, os.cpu_count() or 1))
    stats = Counter()
    if done:
        log(L(f"Resuming: {len(done)} files already checked, skipping them.",
              f"Devam: {len(done)} dosya zaten denetlenmiş, atlanıyor."))
    if tools:
        log(L("Second opinion: ", "İkinci görüş: ") + ", ".join(tools))
    new = not os.path.exists(vpath) or os.path.getsize(vpath) == 0
    t0 = last = time.time()
    n = nb = 0
    counts = Counter()
    with _open_csv(vpath, "a") as vf:
        w = csv.DictWriter(vf, VFIELDS)
        if new:
            w.writeheader()

        todo = sum(1 for _ in iter_tasks(out_dir, done, Counter()))   # cheap CSV pass, for the progress bar

        def emit(rows):
            nonlocal n, nb, last
            for r in rows:
                w.writerow(r)
                n += 1
                nb += r["size"] if isinstance(r["size"], int) else 0
                counts[r["check"]] += 1
            progress.update(done=n, total=max(todo, 1),
                            detail=L(f"{n:,} / {todo:,} files  ·  {nb / 1e9:.2f} GB  ·  good {counts.get('ok', 0):,}  ·  "
                                     f"damaged/cut {counts.get('corrupt', 0) + counts.get('truncated', 0):,}",
                                     f"{n:,} / {todo:,} dosya  ·  {nb / 1e9:.2f} GB  ·  sağlam {counts.get('ok', 0):,}  ·  "
                                     f"bozuk/yarım {counts.get('corrupt', 0) + counts.get('truncated', 0):,}"))
            now = time.time()
            if now - last > 2:
                vf.flush()
                last = now
                if verbose:
                    rate = n / max(now - t0, 1e-9)
                    sys.stderr.write(L(f"\r  {n} files, {nb / 1e9:.2f} GB, {rate:.0f} files/s  ",
                                       f"\r  {n} dosya, {nb / 1e9:.2f} GB, {rate:.0f} dosya/sn  ")
                                     + " ".join(f"{k}={v}" for k, v in sorted(counts.items())) + "   ")

        batches = _batches(iter_tasks(out_dir, done, stats))
        if workers == 1:
            for b in batches:
                emit(run_batch(out_dir, b, tools))
        else:
            from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
            from concurrent.futures.process import BrokenProcessPool
            ex = ProcessPoolExecutor(max_workers=workers)
            pending: dict = {}

            def run_isolated(tasks):
                # Retry files one at a time in a dedicated single-worker pool: if that pool breaks, the file that
                # was running is the culprit for sure; every other file gets a real check.
                iso = ProcessPoolExecutor(max_workers=1)
                try:
                    for t in tasks:
                        try:
                            emit(iso.submit(run_batch, out_dir, [t], tools).result())
                        except BrokenProcessPool:
                            iso.shutdown(wait=False, cancel_futures=True)
                            iso = ProcessPoolExecutor(max_workers=1)
                            emit([dict(source=t[0], path=t[1], ext=t[2], size="", manifest_status=t[3], check=UNSUP,
                                       detail=L("check process crashed (the file could not be checked on its own either)",
                                                "denetim süreci çöktü (dosya tek başına da denetlenemedi)"), checker="")])
                        except Exception:  # noqa: BLE001 - never let one file stop validation
                            emit([dict(source=t[0], path=t[1], ext=t[2], size="", manifest_status=t[3], check=UNSUP,
                                       detail=L("check error", "denetim hatası"), checker="")])
                finally:
                    iso.shutdown(wait=True, cancel_futures=True)

            def collect(fin):
                # A dead worker (e.g. killed by OOM) breaks the whole pool and fails every batch in flight:
                # start a new pool and re-check all failed batches file by file in isolation.
                nonlocal ex
                retry = []
                for fu in fin:
                    b, owner = pending.pop(fu)
                    try:
                        emit(fu.result())
                        continue
                    except BrokenProcessPool:
                        if owner is ex:
                            ex.shutdown(wait=False, cancel_futures=True)
                            ex = None
                    except Exception:  # noqa: BLE001
                        pass
                    retry.extend(b)
                if ex is None:
                    # every other batch of the dead pool is lost as well: retry those too
                    for fu, (b, _owner) in list(pending.items()):
                        pending.pop(fu)
                        try:
                            emit(fu.result())        # finished before the crash, or cancelled/broken -> retry
                        except Exception:  # noqa: BLE001
                            retry.extend(b)
                    ex = ProcessPoolExecutor(max_workers=workers)
                if retry:
                    run_isolated(retry)
            try:
                for b in batches:
                    pending[ex.submit(run_batch, out_dir, b, tools)] = (b, ex)
                    if len(pending) >= workers * 4:
                        fin, _ = wait(set(pending), return_when=FIRST_COMPLETED)
                        collect(fin)
                while pending:
                    fin, _ = wait(set(pending), return_when=FIRST_COMPLETED)
                    collect(fin)
            finally:
                ex.shutdown(wait=True, cancel_futures=True)
        vf.flush()
    if verbose:
        sys.stderr.write("\n")
    elapsed = time.time() - t0
    summary = summarize(out_dir, dict(this_run=dict(files=n, bytes=nb, seconds=round(elapsed, 1),
                                                    resumed_skip=stats["resumed_skip"], workers=workers),
                                      external=tools))
    log(L(f"Checking: {summary['files']} files; ", f"Doğrulama: {summary['files']} dosya; ")
        + ", ".join(f"{k}={v}" for k, v in summary["by_check"].items() if v)
        + L(f"  ({elapsed:.0f} s)  -> {vpath}", f"  ({elapsed:.0f} sn)  -> {vpath}"))
    return summary
