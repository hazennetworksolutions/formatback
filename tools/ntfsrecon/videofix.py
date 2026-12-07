"""Give back their index to videos whose `moov` box was lost from the file (videofix).

Phones and cameras (iPhone, Android, most encoders) write the video data first (`mdat`) and the index (`moov`:
where every frame is and how big) at the end. When the disk is fragmented or the end is overwritten, PhotoRec
carves `ftyp` + `mdat` and stops: the file does not play. The index is often still somewhere else on the disk.

This step:
  1. reads the free areas of the image and lists every `moov` box it finds (the "census");
  2. for every recovered mp4/mov/3gp without a `moov`, looks for an index whose samples add up to exactly the
     size of the file's `mdat` (a property of that one recording);
  3. checks every video sample against the data: each H.264/HEVC sample is a chain of length-prefixed NAL units
     that must add up to the sample size exactly, with valid NAL headers. Samples of all tracks must tile the
     `mdat` without overlap;
  4. writes `VIDEO_REPAIR/<name>_<date>.<ext>` = the file's own bytes + the found index (chunk offsets shifted
     when needed). The source files and the image are only read.

Statuses (VIDEO_REPAIR.csv):
  VERIFIED   every video sample checked and the samples tile the mdat exactly. Not proof the audio is right.
  DUPLICATE  an intact copy of the same recording was already recovered (its path is in `output`); nothing written.
  REASSEMBLED  the file was stored in pieces; every piece was found and every video sample checked across it.
  PARTIAL    as VERIFIED for the samples that are present, but the file is cut short.
  SUSPECT    an index matched by size, but some samples failed the check, or two different indexes both fit.
Nothing here is marked OK: a human looks at the result.

    python -m ntfsrecon videofix <case dir> <output dir (RECOVERED)>
"""
from __future__ import annotations

import csv
import datetime as _dt
import hashlib
import json
import mmap
import os
import re
import struct
import time
from array import array

from . import progress
from .i18n import L

OUT_DIR = "VIDEO_REPAIR"
MANIFEST = "VIDEO_REPAIR.csv"
CENSUS = "moov_census.json"
VIDEO_EXTS = {"mp4", "mov", "m4v", "3gp", "3g2", "qt", "mqv"}
FIELDS = ["status", "source", "output", "moov_offset", "created", "duration_s", "tracks", "video_samples",
          "video_ok", "missing_samples", "note"]
MOOV_MAX = 32 << 20
READ = 64 << 20
_EPOCH_1904 = _dt.datetime(1904, 1, 1, tzinfo=_dt.timezone.utc)
CONTAINERS = {b"moov", b"trak", b"mdia", b"minf", b"stbl", b"edts", b"dinf"}
AVC = {b"avc1", b"avc3"}
HEVC = {b"hvc1", b"hev1"}


class BadMoov(Exception):
    pass


# --------------------------------------------------------------------------- moov parsing

def _u32(b, o):
    return struct.unpack_from(">I", b, o)[0]


def _u64(b, o):
    return struct.unpack_from(">Q", b, o)[0]


def _children(b: bytes, start: int, end: int):
    off = start
    while off + 8 <= end:
        sz, typ = struct.unpack_from(">I4s", b, off)
        hl = 8
        if sz == 1:
            if off + 16 > end:
                raise BadMoov("short box")
            sz, hl = _u64(b, off + 8), 16
        elif sz == 0:
            sz = end - off
        if sz < hl or off + sz > end:
            raise BadMoov(f"box {typ!r} overflows")
        yield typ, off, hl, sz
        off += sz


def _u32s(b: bytes, off: int, n: int) -> array:
    a = array("I", b[off:off + 4 * n])
    if len(a) != n:
        raise BadMoov("table cut short")
    a.byteswap() if array("I", [1]).tobytes()[0] == 1 else None
    return a


def _u64s(b: bytes, off: int, n: int) -> array:
    a = array("Q", b[off:off + 8 * n])
    if len(a) != n:
        raise BadMoov("table cut short")
    a.byteswap() if array("Q", [1]).tobytes()[0] == 1 else None
    return a


class Track:
    def __init__(self):
        self.handler = b""
        self.fmt = b""
        self.nal_len = 0             # NAL length field size (avcC/hvcC), 0 = not a NAL codec
        self.chunks: array | None = None
        self.chunk_box = None        # (offset of the table inside moov bytes, entry width 4/8)
        self.sizes: array | None = None
        self.fixed = 0               # stsz with one size for all samples (PCM audio): sizes is not expanded
        self.count = 0
        self.stsc: list[tuple[int, int]] = []
        self.sync: set[int] | None = None

    @property
    def total(self) -> int:
        return self.fixed * self.count if self.fixed else sum(self.sizes)

    def samples(self):
        """(file offset, size) of every sample, in order."""
        n_ch = len(self.chunks)
        k = 0
        for i, (first, spc) in enumerate(self.stsc):
            last = self.stsc[i + 1][0] - 1 if i + 1 < len(self.stsc) else n_ch
            for c in range(first - 1, min(last, n_ch)):
                off = self.chunks[c]
                for _ in range(spc):
                    if k >= self.count:
                        return
                    sz = self.fixed or self.sizes[k]
                    yield off, sz
                    off += sz
                    k += 1

    def spans(self):
        """Like samples(), but one span per chunk for fixed-size samples (millions of PCM samples)."""
        if not self.fixed:
            yield from self.samples()
            return
        n_ch, k = len(self.chunks), 0
        for i, (first, spc) in enumerate(self.stsc):
            last = self.stsc[i + 1][0] - 1 if i + 1 < len(self.stsc) else n_ch
            for c in range(first - 1, min(last, n_ch)):
                n = min(spc, self.count - k)
                if n <= 0:
                    return
                yield self.chunks[c], n * self.fixed
                k += n


class Moov:
    def __init__(self, data: bytes, offset: int = -1):
        self.data = data
        self.offset = offset
        self.created = None
        self.duration_s = 0.0
        self.tracks: list[Track] = []
        if data[4:8] != b"moov":
            raise BadMoov("not a moov")
        self._parse()
        self.total = sum(t.total for t in self.tracks)
        offs = [t.chunks[0] for t in self.tracks if len(t.chunks)]
        self.first = min(offs) if offs else 0
        ends = [o + s for t in self.tracks for o, s in t.spans()]
        self.extent = (max(ends) - self.first) if ends else 0
        self.digest = hashlib.blake2b(data, digest_size=16).hexdigest()

    def _parse(self):
        b = self.data
        _t, _o, hl, sz = next(_children(b, 0, len(b)))
        for typ, off, chl, csz in _children(b, hl, sz):
            if typ == b"mvhd":
                v = b[off + chl]
                p = off + chl + 4
                if v == 1:
                    created, scale, dur = _u64(b, p), _u32(b, p + 16), _u64(b, p + 20)
                else:
                    created, scale, dur = _u32(b, p), _u32(b, p + 8), _u32(b, p + 12)
                if created:
                    try:
                        self.created = _EPOCH_1904 + _dt.timedelta(seconds=created)
                    except OverflowError:
                        pass
                self.duration_s = dur / scale if scale else 0.0
            elif typ == b"trak":
                t = Track()
                self._trak(t, off + chl, off + csz)
                if t.chunks is not None and t.count and t.stsc:
                    self.tracks.append(t)
        if not self.tracks:
            raise BadMoov("no usable track")

    def _trak(self, t: Track, start: int, end: int):
        b = self.data
        for typ, off, hl, sz in _children(b, start, end):
            p = off + hl
            if typ in CONTAINERS:
                self._trak(t, p, off + sz)
            elif typ == b"hdlr" and not t.handler:      # mdia/hdlr (vide/soun); minf/hdlr is the data handler
                t.handler = b[p + 8:p + 12]
            elif typ == b"stsd" and _u32(b, p + 4):
                esz, fmt = struct.unpack_from(">I4s", b, p + 8)
                t.fmt = fmt
                entry = b[p + 8:p + 8 + esz]
                for name, at in ((b"avcC", 4), (b"hvcC", 21)):
                    i = entry.find(name)
                    if i >= 4 and i + 4 + at < len(entry):
                        t.nal_len = (entry[i + 4 + at] & 3) + 1
            elif typ in (b"stco", b"co64"):
                n = _u32(b, p + 4)
                w = 4 if typ == b"stco" else 8
                t.chunks = (_u32s if w == 4 else _u64s)(b, p + 8, n)
                t.chunk_box = (p + 8, w)
            elif typ == b"stsz":
                fixed, n = _u32(b, p + 4), _u32(b, p + 8)
                t.fixed, t.count = fixed, n
                t.sizes = None if fixed else _u32s(b, p + 12, n)
            elif typ == b"stsc":
                n = _u32(b, p + 4)
                t.stsc = [(_u32(b, p + 8 + 12 * i), _u32(b, p + 12 + 12 * i)) for i in range(n)]
            elif typ == b"stss":
                n = _u32(b, p + 4)
                t.sync = set(_u32s(b, p + 8, n))

    def shifted(self, delta: int) -> bytes | None:
        """The moov with every chunk offset moved by delta (None if a 32-bit table would overflow)."""
        if not delta:
            return self.data
        out = bytearray(self.data)
        for t in self.tracks:
            p, w = t.chunk_box
            for i, c in enumerate(t.chunks):
                v = c + delta
                if v < 0 or (w == 4 and v > 0xFFFFFFFF):
                    return None
                struct.pack_into(">I" if w == 4 else ">Q", out, p + i * w, v)
        return bytes(out)


# --------------------------------------------------------------------------- files without moov

def top_boxes(f, size: int):
    pos, out = 0, []
    while pos + 8 <= size and len(out) < 10000:
        f.seek(pos)
        h = f.read(16)
        sz, typ = struct.unpack(">I4s", h[:8])
        hl = 8
        if sz == 1 and len(h) == 16:
            sz, hl = struct.unpack(">Q", h[8:16])[0], 16
        elif sz == 0:
            sz = size - pos
        if sz < hl or not all(32 <= c < 127 for c in typ):
            break
        out.append((typ, pos, hl, sz))
        pos += sz
    return out


def moovless(path: str) -> dict | None:
    """ftyp + mdat but no moov: payload offset, declared and available payload length."""
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            boxes = top_boxes(f, size)
    except OSError:
        return None
    types = [b[0] for b in boxes]
    if not boxes or types[0] != b"ftyp" or b"mdat" not in types or b"moov" in types or b"moof" in types:
        return None
    _t, pos, hl, sz = boxes[types.index(b"mdat")]
    payload = pos + hl
    return dict(path=path, size=size, payload=payload, declared=sz - hl, available=max(0, min(sz, size - pos) - hl))


# --------------------------------------------------------------------------- census of moov boxes in the image

def census(image: str, ranges: list[tuple[int, int]], log=print) -> list[dict]:
    """Every parsable moov box in the given byte ranges of the image (deduplicated by content)."""
    total = sum(b - a for a, b in ranges) or 1
    seen, out, done, last = set(), [], 0, 0.0
    with open(image, "rb") as img:
        for a, b in ranges:
            pos = a
            while pos < b:
                img.seek(pos)
                buf = img.read(min(READ, b - pos) + 16)
                if not buf:
                    break
                i = buf.find(b"moov", 4)
                while i != -1 and i < READ + 4:
                    start = pos + i - 4
                    sz = _u32(buf, i - 4)
                    if 16 < sz <= MOOV_MAX and (buf[i + 8:i + 12] in (b"mvhd", b"prfl", b"udta", b"trak")
                                                if i + 12 <= len(buf) else True):
                        img.seek(start)
                        data = img.read(sz)
                        try:
                            m = Moov(data, start)
                        except (BadMoov, struct.error, IndexError, ValueError, OverflowError):
                            m = None
                        if m is not None and m.digest not in seen:
                            seen.add(m.digest)
                            out.append(dict(offset=start, size=sz, total=m.total, extent=m.extent, first=m.first,
                                            created=m.created.isoformat() if m.created else "",
                                            tracks=[(t.handler.decode("latin-1"), t.fmt.decode("latin-1"))
                                                    for t in m.tracks]))
                    i = buf.find(b"moov", i + 1)
                step = min(READ, b - pos)
                pos += step
                done += step
                if time.time() - last > 2:
                    last = time.time()
                    progress.update(done=done, total=total,
                                    detail=L(f"looking for video indexes: {done / 1e9:.0f} / {total / 1e9:.0f} GB, "
                                             f"{len(out):,} found",
                                             f"video dizinleri aranıyor: {done / 1e9:.0f} / {total / 1e9:.0f} GB, "
                                             f"{len(out):,} bulundu"))
    return out


# --------------------------------------------------------------------------- checking a pairing

def _nal_ok(b, nal_len: int, hevc: bool) -> bool:
    pos, n = 0, len(b)
    if n == 0:
        return False
    while pos < n:
        if pos + nal_len > n:
            return False
        ln = int.from_bytes(b[pos:pos + nal_len], "big")
        pos += nal_len
        if ln == 0 or pos + ln > n:
            return False
        h = b[pos]
        if h & 0x80:
            return False
        typ = (h >> 1) & 0x3F if hevc else h & 0x1F
        if (hevc and typ > 40) or (not hevc and not 1 <= typ <= 23):
            return False
        pos += ln
    return pos == n


def check(m: Moov, mm, info: dict) -> dict:
    """Check moov m against the moov-less file mapped in mm."""
    delta = info["payload"] - m.first
    lo, hi_decl, hi_avail = info["payload"], info["payload"] + info["declared"], info["payload"] + info["available"]
    spans, vs, vok, missing, bad_first = [], 0, 0, 0, None
    outside = False
    for t in m.tracks:
        nal = t.nal_len if t.fmt in AVC | HEVC else 0
        for o, s in (t.samples() if nal else t.spans()):
            a = o + delta
            if a < lo or a + s > hi_decl:
                outside = True
                continue
            spans.append((a, a + s))
            if a + s > hi_avail:
                missing += 1
                continue
            if nal:
                vs += 1
                if _nal_ok(mm[a:a + s], nal, t.fmt in HEVC):
                    vok += 1
                elif bad_first is None:
                    bad_first = a
    spans.sort()
    overlap = any(spans[i][0] < spans[i - 1][1] for i in range(1, len(spans)))
    covered = sum(b - a for a, b in spans)
    tiles = not outside and not overlap and covered == info["declared"]
    if vs and vok == vs and tiles:
        status = "PARTIAL" if missing else "VERIFIED"
    else:
        status = "SUSPECT"
    notes = []
    if not vs:
        notes.append(L("no H.264/HEVC track: samples not checked", "H.264/HEVC izi yok: örnekler kontrol edilmedi"))
    if outside:
        notes.append(L("index points outside the data", "dizin verinin dışını gösteriyor"))
    if overlap:
        notes.append(L("samples overlap", "örnekler üst üste biniyor"))
    if not tiles and not outside and not overlap:
        notes.append(L(f"samples cover {covered:,} of {info['declared']:,} bytes",
                       f"örnekler {info['declared']:,} baytın {covered:,} kadarını kapsıyor"))
    if vs and vok < vs:
        notes.append(L(f"{vs - vok} video samples failed (first at byte {bad_first:,}): data mixed in or fragmented",
                       f"{vs - vok} video örneği tutmadı (ilki {bad_first:,}. baytta): araya başka veri girmiş "
                       f"ya da dosya parçalı"))
    if missing:
        notes.append(L(f"file cut short: {missing} samples missing", f"dosya kesik: {missing} örnek eksik"))
    return dict(status=status, delta=delta, video_samples=vs, video_ok=vok, missing=missing,
                score=(status == "VERIFIED", status == "PARTIAL", vok, -missing), note="; ".join(notes))


# --------------------------------------------------------------------------- following a fragmented file

NEAR = 64 << 20          # the next piece of a file is looked for this far before and after where it would be,
FAR = 512 << 20          # then this far (on a real disk pieces were roughly 30-300 MB away)
CONFIRM = 3              # a found piece must carry this many more whole video frames (or all that are left)
MAX_PIECES = 64


class _Mapped:
    """File offsets -> image offsets through a list of pieces [(file_start, image_start)], sorted."""

    def __init__(self, img, pieces):
        self.img, self.pieces = img, pieces

    def where(self, f: int) -> int:
        fs, ds = max((p for p in self.pieces if p[0] <= f), key=lambda p: p[0])
        return ds + (f - fs)

    def read(self, f: int, n: int) -> bytes:
        out = bytearray()
        while n > 0:
            nxt = min((p[0] for p in self.pieces if p[0] > f), default=None)
            take = n if nxt is None else min(n, nxt - f)
            self.img.seek(self.where(f))
            got = self.img.read(take)
            out += got
            if len(got) < take:
                break
            f += take
            n -= take
        return bytes(out)


def _video_samples(m: Moov, delta: int):
    out = []
    for t in m.tracks:
        if t.fmt in AVC | HEVC and t.nal_len:
            out += [(o + delta, s, t.nal_len, t.fmt in HEVC) for o, s in t.samples()]
    out.sort()
    return out


def _chain_at(get, n: int, nal_len: int, hevc: bool) -> bool:
    """Like _nal_ok, but reads only the bytes the chain needs through get(i) (cheap for many candidates)."""
    pos = 0
    while pos < n:
        if pos + nal_len > n:
            return False
        ln = 0
        for k in range(nal_len):
            ln = (ln << 8) | get(pos + k)
        pos += nal_len
        if ln == 0 or pos + ln > n:
            return False
        h = get(pos)
        if h & 0x80:
            return False
        typ = (h >> 1) & 0x3F if hevc else h & 0x1F
        if (hevc and typ > 40) or (not hevc and not 1 <= typ <= 23):
            return False
        pos += ln
    return pos == n


def _confirm(img, pieces, vids, i) -> bool:
    trial = _Mapped(img, pieces)
    for a2, s2, n2, h2 in vids[i:i + 1 + CONFIRM]:
        if not _nal_ok(trial.read(a2, s2), n2, h2):
            return False
    return True


def _breaks(img, pieces, vids, i, shift, a, cluster):
    """Break points b for a piece found with this shift whose result keeps every video frame exact: cluster
    borders at or before the failing frame (latest first), then the frame start itself."""
    lo = pieces[-1][0] + 1
    cands = [b for b in range(a - a % cluster, lo - 1, -cluster)] + [a]
    out = []
    for b in dict.fromkeys(cands):
        trial = pieces + [(b, b + shift)]
        mp = _Mapped(img, trial)
        if all(_nal_ok(mp.read(x, s2), n2, h2) for x, s2, n2, h2 in vids[:i] if x + s2 > b) \
                and _confirm(img, trial, vids, i):
            out.append(b)
    return out


def defragment(m: Moov, delta: int, info: dict, img, disk_off: int, cluster: int = 4096):
    """Follow a carved file that was stored in pieces: PhotoRec took its first piece plus whatever followed it on
    the disk. Every video frame has a known size and must be an exact NAL chain, so where the frames stop
    matching, the next piece is looked for near that place and accepted only when the failing frame and the
    next CONFIRM frames all match, at exactly one place (one shift between file and disk).

    Two kinds of break are tried: the piece starts at or before the failing frame (the frame is searched whole;
    4 KiB grid first, then 512 bytes), or the break falls inside the frame (cluster borders inside it).
    Returns (pieces, all_ok, note)."""
    vids = [v for v in _video_samples(m, delta) if v[0] + v[1] <= info["payload"] + info["declared"]]
    pieces = [(0, disk_off)]
    mp = _Mapped(img, pieces)
    unsure = []
    i = 0
    while i < len(vids):
        a, sz, nl, hv = vids[i]
        if _nal_ok(mp.read(a, sz), nl, hv):
            i += 1
            continue
        if len(pieces) >= MAX_PIECES:
            return pieces, False, L("too many pieces", "çok fazla parça")
        expect = mp.where(a)
        hits = {}                                   # shift (disk - file) -> break points
        for span, steps in ((NEAR, (cluster, 512)), (FAR, (cluster,))):
            w0 = max(0, expect - span)
            img.seek(w0)
            win = img.read(2 * span + 2 * cluster)
            # (1) the piece starts at or before the failing frame: search the frame whole
            for step in steps:
                res = (disk_off + a - w0) % step    # same place within a sector/cluster as the file's start
                for x in range(res, len(win) - sz, step):
                    h = win[x + nl] if x + nl < len(win) else 0
                    if h & 0x80 or (nl == 4 and win[x] != 0):     # cheap filter: forbidden bit, lengths < 16 MB
                        continue
                    if not _chain_at(lambda k: win[x + k], sz, nl, hv):
                        continue
                    shift = w0 + x - a
                    if shift in hits or shift == expect - a:
                        continue
                    bs = _breaks(img, pieces, vids, i, shift, a, cluster)
                    if bs:
                        hits[shift] = bs
                if hits:
                    break
            # (2) the break is inside the failing frame, at a cluster border
            if not hits:
                for b in range(a - a % cluster + cluster, a + sz, cluster):
                    if b <= pieces[-1][0]:
                        continue
                    head = mp.read(a, b - a)
                    nb = len(head)
                    res = (disk_off + b - w0) % cluster
                    for x in range(res, len(win) - (a + sz - b), cluster):
                        if not _chain_at(lambda k: head[k] if k < nb else win[x + k - nb], sz, nl, hv):
                            continue
                        shift = w0 + x - b
                        if shift not in hits and _confirm(img, pieces + [(b, b + shift)], vids, i):
                            hits[shift] = [b]
            del win
            if hits:
                break
        if len(hits) != 1:
            return pieces, False, (L(f"next piece after byte {a:,} not found nearby", f"{a:,}. bayttan sonraki "
                                     f"parça yakında bulunamadı") if not hits else
                                   L(f"{len(hits)} places fit after byte {a:,}", f"{a:,}. bayttan sonra "
                                     f"{len(hits)} yer uyuyor"))
        (shift, bs), = hits.items()
        on_grid = [b for b in bs if b % cluster == 0]
        b = on_grid[0] if on_grid else bs[0]
        if len(bs) > 1:
            # bytes between the possible breaks are not video frames (sound, metadata): if the old place and the
            # new piece disagree there, those bytes may come from the wrong place
            lo, hi = min(bs), max(bs)
            old_bytes = mp.read(lo, hi - lo)
            img.seek(lo + shift)
            if old_bytes != img.read(hi - lo):
                unsure.append((lo, hi))
        if not on_grid:
            unsure.append((b, b))
        pieces.append((b, b + shift))
        pieces.sort()
        mp = _Mapped(img, pieces)
    note = L(f"put together from {len(pieces)} pieces", f"{len(pieces)} parçadan birleştirildi")
    if unsure:
        note += L(f"; non-video bytes near {len(unsure)} breaks may be off (a short sound/metadata glitch)",
                  f"; {len(unsure)} kopukluğun yanındaki video dışı baytlar yanlış olabilir (kısa ses/bilgi "
                  f"aksaması)")
    return pieces, True, note


_PR_NAME = re.compile(r"^[fb](\d+)(?:_[^.]*)?\.\w+$")


def _offset_from_name(path: str, img, bases: list[int]) -> int | None:
    """Files that an EARLIER PhotoRec run saved on this disk (recup_dir/f<sector>.mov) carry the sector where
    they were found. The partition that run scanned is unknown, so every volume start is tried; the place is
    accepted only when the file's first 4 KiB are there in the image, at exactly one of them."""
    m = _PR_NAME.match(os.path.basename(path))
    if not m:
        return None
    try:
        with open(path, "rb") as f:
            head = f.read(4096)
    except OSError:
        return None
    if len(head) < 512:
        return None
    hits = set()
    for base in bases:
        d = base + int(m.group(1)) * 512
        img.seek(d)
        if img.read(len(head)) == head:
            hits.add(d)
    return hits.pop() if len(hits) == 1 else None


COPY_KEY = 16 << 10      # a moov-less file and a complete one whose mdat starts with the same 16 KiB: same recording


def _payload_key(path: str):
    """(key of the first COPY_KEY bytes of the mdat payload, declared mdat payload size, has moov)."""
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            boxes = top_boxes(f, size)
            types = [b[0] for b in boxes]
            if not boxes or types[0] != b"ftyp" or b"mdat" not in types:
                return None
            _t, pos, hl, sz = boxes[types.index(b"mdat")]
            if sz - hl < COPY_KEY or pos + hl + COPY_KEY > size:
                return None
            f.seek(pos + hl)
            key = hashlib.blake2b(f.read(COPY_KEY), digest_size=16).hexdigest()
            return key, sz - hl, b"moov" in types
    except (OSError, struct.error):
        return None


def _copy_ok(path: str) -> bool:
    """A complete video: its own moov, every video sample inside the file and an exact NAL chain."""
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            boxes = top_boxes(f, size)
            mv = [b for b in boxes if b[0] == b"moov"]
            if not mv:
                return False
            _t, pos, _hl, sz = mv[0]
            m = Moov(bytes(mm[pos:pos + sz]))
            n = 0
            for a, s2, nl, hv in _video_samples(m, 0):
                if a + s2 > size or not _nal_ok(mm[a:a + s2], nl, hv):
                    return False
                n += 1
            return n > 0
    except (OSError, ValueError, BadMoov, struct.error, IndexError, OverflowError):
        return False


def _carved_offsets(out_dir: str) -> dict:
    """CARVED path -> its byte offset in the image (from CARVED.manifest.csv)."""
    res = {}
    try:
        with open(os.path.join(out_dir, "CARVED.manifest.csv"), encoding="utf-8", newline="") as f:
            for r in csv.DictReader(f):
                if r.get("status") == "KEPT" and r.get("path") and r.get("offset"):
                    res[os.path.normcase(os.path.join(out_dir, r["path"]))] = int(r["offset"])
    except (OSError, ValueError, csv.Error):
        pass
    return res


# --------------------------------------------------------------------------- driver

def _free_ranges(case_dir: str, total: int) -> list[tuple[int, int]]:
    from .analyze import Ranges
    from .carve import _free_ranges as fr
    try:
        with open(os.path.join(case_dir, "allocated_ranges.json")) as f:
            alloc = Ranges(json.load(f))
    except (OSError, ValueError):
        return [(0, total)]
    return fr(alloc, total)


def _candidates_files(out_dir: str):
    for dp, dns, fns in os.walk(out_dir):
        dns[:] = [d for d in dns if d != OUT_DIR and not d.startswith("_")]
        for fn in fns:
            if fn.rsplit(".", 1)[-1].lower() in VIDEO_EXTS:
                yield os.path.join(dp, fn)


def videofix(case_dir: str, out_dir: str, log=print, rescan: bool = False) -> dict:
    with open(os.path.join(case_dir, "analysis.json"), encoding="utf-8") as f:
        image = json.load(f)["image"]
    total = os.path.getsize(image)
    dest = os.path.join(out_dir, OUT_DIR)
    os.makedirs(dest, exist_ok=True)
    old = [fn for fn in os.listdir(dest) if fn.rsplit(".", 1)[-1].lower() in VIDEO_EXTS | {"tmp"}]
    for fn in old:                         # results of an earlier run (only files this step wrote)
        try:
            os.remove(os.path.join(dest, fn))
        except OSError:
            pass
    if old:
        log(L(f"{len(old)} results of the previous run removed; they are made again if still needed",
              f"önceki çalıştırmanın {len(old)} sonucu silindi; hâlâ gerekenler yeniden yapılır"))

    log(L("Looking for videos whose index is missing...", "İndeksi (moov) eksik videolar aranıyor..."))
    files, copies = [], {}
    for p in _candidates_files(out_dir):
        x = moovless(p)
        if x and x["declared"] > 0:
            files.append(x)
            continue
        k = _payload_key(p)
        if k and k[2]:
            copies.setdefault((k[0], k[1]), []).append(p)
    log(L(f"{len(files):,} videos without an index", f"indeksi olmayan {len(files):,} video"))
    summary = dict(moovless=len(files), census=0, DUPLICATE=0, VERIFIED=0, REASSEMBLED=0, PARTIAL=0, SUSPECT=0,
                   no_match=0)
    if not files:
        return summary

    # a complete, intact copy of the same recording was already recovered: nothing to repair
    rows, left = [], []
    for info in files:
        k = _payload_key(info["path"])
        same = copies.get((k[0], k[1]), []) if k else []
        good = next((c for c in same if _copy_ok(c)), None)
        if good is None:
            left.append(info)
            continue
        summary["DUPLICATE"] += 1
        rows.append(dict(status="DUPLICATE", source=os.path.relpath(info["path"], out_dir).replace(os.sep, "/"),
                         output=os.path.relpath(good, out_dir).replace(os.sep, "/"), moov_offset="", created="",
                         duration_s="", tracks="", video_samples="", video_ok="", missing_samples="",
                         note=L("an intact copy of the same recording is already recovered (see output)",
                                "aynı kaydın sağlam bir kopyası zaten kurtarılmış (output sütunu)")))
    log(L(f"{summary['DUPLICATE']:,} of them already have an intact copy", f"bunların {summary['DUPLICATE']:,} "
          f"tanesinin zaten sağlam bir kopyası var"))
    files = left

    if not files:
        _write_results(out_dir, dest, rows, summary, log)
        return summary
    cpath = os.path.join(dest, CENSUS)
    stamp = [image, total, int(os.path.getmtime(image))]
    cen = None
    if not rescan:
        try:
            with open(cpath, encoding="utf-8") as f:
                c = json.load(f)
            if c.get("stamp") == stamp:
                cen = c["moovs"]
        except (OSError, ValueError, KeyError):
            pass
    if cen is None:
        ranges = _free_ranges(case_dir, total)
        log(L(f"Reading {sum(b - a for a, b in ranges) / 1e9:.0f} GB of free space for video indexes...",
              f"Boş alandaki {sum(b - a for a, b in ranges) / 1e9:.0f} GB video indeksi için okunuyor..."))
        cen = census(image, ranges, log)
        with open(cpath + ".tmp", "w", encoding="utf-8") as f:
            json.dump(dict(stamp=stamp, moovs=cen), f)
        os.replace(cpath + ".tmp", cpath)
    summary["census"] = len(cen)
    log(L(f"{len(cen):,} video indexes on the disk", f"diskte {len(cen):,} video indeksi"))

    by_total: dict[int, list[dict]] = {}
    for c in cen:
        by_total.setdefault(c["total"], []).append(c)
        if c["extent"] != c["total"]:
            by_total.setdefault(c["extent"], []).append(c)

    carved_at = _carved_offsets(out_dir)
    with open(os.path.join(case_dir, "analysis.json"), encoding="utf-8") as f:
        vols = json.load(f).get("volumes") or []
    bases = sorted({0} | {int(v["start"]) for v in vols if isinstance(v.get("start"), int)})
    with open(image, "rb") as img:
        for n, info in enumerate(files):
            progress.update(done=n, total=len(files),
                            detail=L(f"pairing videos: {n:,} / {len(files):,}", f"videolar eşleştiriliyor: "
                                                                                 f"{n:,} / {len(files):,}"))
            cands = by_total.get(info["declared"], [])
            src = os.path.relpath(info["path"], out_dir).replace(os.sep, "/")
            if not cands:
                summary["no_match"] += 1
                continue
            results = []
            with open(info["path"], "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                for c in cands:
                    img.seek(c["offset"])
                    try:
                        m = Moov(img.read(c["size"]), c["offset"])
                    except (BadMoov, struct.error, IndexError, ValueError, OverflowError):
                        continue
                    results.append((check(m, mm, info), m))
            if not results:
                summary["no_match"] += 1
                continue
            results.sort(key=lambda r: r[0]["score"], reverse=True)
            r, m = results[0]
            notes = [r["note"]] if r["note"] else []
            good = [x for x in results if x[0]["status"] in ("VERIFIED", "PARTIAL")]
            if len({x[1].digest for x in good}) > 1:
                r = dict(r, status="SUSPECT")
                notes.append(L(f"{len(good)} different indexes fit this file", f"bu dosyaya {len(good)} farklı "
                                                                                 f"indeks uyuyor"))
            pieces = None
            dpos = carved_at.get(os.path.normcase(info["path"]))
            if dpos is None and r["status"] == "SUSPECT" and r["video_ok"]:
                dpos = _offset_from_name(info["path"], img, bases)
            if r["status"] == "SUSPECT" and r["video_ok"] and dpos is not None and len(good) <= 1:
                pieces, whole, why = defragment(m, r["delta"], info, img, dpos)
                if whole and len(pieces) > 1:
                    r = dict(r, status="REASSEMBLED", video_ok=r["video_samples"])   # every frame checked
                    notes = [why]
                else:
                    notes.append(why)
                    pieces = None
            moov = m.shifted(r["delta"])
            if moov is None:
                notes.append(L("offsets do not fit a 32-bit table", "ofsetler 32 bitlik tabloya sığmıyor"))
                summary["no_match"] += 1
                continue
            base = os.path.splitext(os.path.basename(info["path"]))[0]
            when = m.created.strftime("%Y%m%d_%H%M%S") if m.created else "undated"
            ext = info["path"].rsplit(".", 1)[-1].lower()
            name = f"{base}_{when}.{ext}"
            outp = os.path.join(dest, name)
            if pieces:                       # the file's own pieces, read from the image
                mp = _Mapped(img, pieces)
                end = info["payload"] + info["declared"]
                with open(outp + ".tmp", "wb") as o:
                    for f0 in range(0, end, 8 << 20):
                        o.write(mp.read(f0, min(8 << 20, end - f0)))
                    o.write(moov)
            else:
                end = info["payload"] + info["available"]
                with open(info["path"], "rb") as f, open(outp + ".tmp", "wb") as o:
                    left = end
                    while left:
                        chunk = f.read(min(left, 8 << 20))
                        if not chunk:
                            break
                        o.write(chunk)
                        left -= len(chunk)
                    o.write(moov)
            os.replace(outp + ".tmp", outp)
            if m.created:
                ts = m.created.timestamp()
                os.utime(outp, (ts, ts))
            summary[r["status"]] += 1
            rows.append(dict(status=r["status"], source=src, output=f"{OUT_DIR}/{name}", moov_offset=m.offset,
                             created=m.created.isoformat() if m.created else "", duration_s=round(m.duration_s, 1),
                             tracks=" ".join(f"{t.handler.decode('latin-1')}:{t.fmt.decode('latin-1')}"
                                             for t in m.tracks),
                             video_samples=r["video_samples"], video_ok=r["video_ok"],
                             missing_samples=r["missing"], note="; ".join(notes)))
    _write_results(out_dir, dest, rows, summary, log)
    return summary


def _write_results(out_dir, dest, rows, summary, log):
    with open(os.path.join(out_dir, MANIFEST), "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, FIELDS)
        w.writeheader()
        w.writerows(rows)
    with open(os.path.join(dest, "summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=1)
    log(L(f"Videos: {summary['DUPLICATE']} already had an intact copy, {summary['VERIFIED']} repaired and verified, "
          f"{summary['REASSEMBLED']} put together from pieces, "
          f"{summary['PARTIAL']} partial, "
          f"{summary['SUSPECT']} to check, {summary['no_match']} without a matching index -> {dest}",
          f"Videolar: {summary['DUPLICATE']} tanesinin zaten sağlam kopyası var, {summary['VERIFIED']} onarılıp "
          f"doğrulandı, {summary['REASSEMBLED']} parçalardan birleştirildi, "
          f"{summary['PARTIAL']} kısmi, "
          f"{summary['SUSPECT']} kontrol edilmeli, {summary['no_match']} için uyan indeks yok -> {dest}"))
