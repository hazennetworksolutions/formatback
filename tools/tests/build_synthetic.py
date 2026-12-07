#!/usr/bin/env python3
"""Independent synthetic NTFS 3.1 image builder + ground truth for ntfsrecon tests.

    python3 build_synthetic.py SCENARIO OUT.img OUT_truth.json [--seed N]
    python3 build_synthetic.py all OUT_DIR [--seed N]        (writes OUT_DIR/<scenario>.img + _truth.json)

Importable:  build(scenario, path, seed=1) -> truth dict   (writes the image to `path`)

Scenarios: plain, quickformat_same_offset, repartitioned_shift, fragmented_and_sparse, windows_installed,
compressed_efs.

This file deliberately shares no code with ntfsrecon.  Structures follow the libyal
"New Technologies File System (NTFS)" format documentation and the ntfs-3g layout.h
definitions (MFT record header, attribute headers, mapping pairs, INDX/index entries,
$ATTRIBUTE_LIST entries, boot sector).

Ground-truth semantics (per old file/dir, field `expect`):
  recovered         record survives, full path (relative to old root) reconstructable, data intact.
                    For a lost directory: the directory can be re-created as a placeholder named from a
                    surviving INDX entry of its parent and it has surviving descendants (times not recoverable).
  recovered_orphan  record and data survive but the parent chain is broken (ends under $ORPHANS).
  record_lost       MFT record overwritten; not recoverable from metadata (carving aside).
  overwritten       record survives but every data byte lies in ranges written after the old FS.
  partial           record survives, some data bytes were overwritten (or an extension record was lost).
  undetectable_damage  record survives, data bytes were overwritten, but only in clusters that are FREE in the
                    new $Bitmap (new files written then deleted): a bitmap-based tool will wrongly say OK.
                    `damage` says overwritten|partial.
  encrypted_raw     EFS stream: record and data intact, expected output = raw stored (encrypted) bytes.
For compressed files sha256 is of the decompressed content and data_ranges are the physical clusters.
`si_ctime` is the $STANDARD_INFORMATION *creation* time; `si_mft_mtime` is the MFT-change time.
"""
from __future__ import annotations

import argparse
import bisect
import datetime as _dt
import hashlib
import json
import os
import random
import struct
import sys
from collections import Counter, defaultdict

SECTOR = 512
MiB = 1024 * 1024
RECORD_SIZE = 1024
INDEX_BLOCK = 4096
EPOCH_DELTA = 11644473600  # seconds 1601-01-01 -> 1970-01-01

AT_SI, AT_AL, AT_FN, AT_OBJID, AT_SD = 0x10, 0x20, 0x30, 0x40, 0x50
AT_VOLNAME, AT_VOLINFO, AT_DATA, AT_IR, AT_IA, AT_BITMAP = 0x60, 0x70, 0x80, 0x90, 0xA0, 0xB0
ATTR_END = 0xFFFFFFFF

NS_POSIX, NS_WIN32, NS_DOS, NS_WIN32DOS = 0, 1, 2, 3

FA_READONLY, FA_HIDDEN, FA_SYSTEM, FA_ARCHIVE, FA_SPARSE = 0x01, 0x02, 0x04, 0x20, 0x200
FN_DIR_FLAG = 0x10000000  # FILE_ATTR_DUP_FILE_NAME_INDEX_PRESENT

ATTRF_COMPRESSED, ATTRF_ENCRYPTED, ATTRF_SPARSE = 0x0001, 0x4000, 0x8000
AT_LUS = 0x100  # $LOGGED_UTILITY_STREAM
FA_COMPRESSED, FA_ENCRYPTED = 0x800, 0x4000


def efs_blob(tag: str) -> bytes:
    """Stand-in for the $EFS stream (DDF/DRF key rings): header + deterministic opaque bytes."""
    r = random.Random(f"efs:{tag}")
    body = r.randbytes(0x150)
    return struct.pack("<IIIIQ", 0x18 + len(body), 0, 2, 0, 0) + body

SCENARIOS = ("plain", "quickformat_same_offset", "repartitioned_shift", "fragmented_and_sparse",
             "windows_installed", "compressed_efs")


# --------------------------------------------------------------------------- small helpers

def a8(n: int) -> int:
    return (n + 7) & ~7


def cdiv(a: int, b: int) -> int:
    return -(-a // b)


def ft(y, mo, d, h=0, mi=0, s=0) -> int:
    t = _dt.datetime(y, mo, d, h, mi, s, tzinfo=_dt.timezone.utc)
    return (int(t.timestamp()) + EPOCH_DELTA) * 10_000_000


def ft_iso(v: int) -> str:
    secs, frac = divmod(v, 10_000_000)
    t = _dt.datetime.fromtimestamp(secs - EPOCH_DELTA, tz=_dt.timezone.utc)
    s = t.strftime("%Y-%m-%dT%H:%M:%S")
    return s + (f".{frac:07d}Z" if frac else "Z")


def u16len(name: str) -> int:
    return len(name.encode("utf-16-le")) // 2


def merge_ranges(rs):
    out = []
    for a, b in sorted(r for r in rs if r[1] > r[0]):
        if out and a <= out[-1][1]:
            if b > out[-1][1]:
                out[-1][1] = b
        else:
            out.append([a, b])
    return out


class RangeSet:
    def __init__(self, ranges=()):
        self.r = merge_ranges(ranges)
        self.starts = [a for a, _ in self.r]

    def overlap(self, a: int, b: int) -> int:
        i = max(bisect.bisect_right(self.starts, a) - 1, 0)
        tot = 0
        while i < len(self.r) and self.r[i][0] < b:
            lo, hi = max(a, self.r[i][0]), min(b, self.r[i][1])
            if hi > lo:
                tot += hi - lo
            i += 1
        return tot


_UPCASE = None


def upcase_table():
    global _UPCASE
    if _UPCASE is None:
        t = list(range(65536))
        for c in range(65536):
            if 0xD800 <= c < 0xE000:
                continue
            u = chr(c).upper()
            if len(u) == 1 and ord(u) < 0x10000:
                t[c] = ord(u)
        _UPCASE = t
    return _UPCASE


def name_units(name: str):
    b = name.encode("utf-16-le")
    return struct.unpack(f"<{len(b) // 2}H", b)


def collate_key(name: str):
    """COLLATION_FILE_NAME: compare upcased UTF-16 units, case-sensitive tiebreak."""
    u = name_units(name)
    t = upcase_table()
    return (tuple(t[x] for x in u), u)


# --------------------------------------------------------------------------- on-disk primitives

def apply_fixups(buf: bytearray, usa_ofs: int, usa_count: int, usn: int) -> None:
    struct.pack_into("<H", buf, usa_ofs, usn)
    for i in range(1, usa_count):
        end = i * SECTOR - 2
        buf[usa_ofs + 2 * i:usa_ofs + 2 * i + 2] = buf[end:end + 2]
        struct.pack_into("<H", buf, end, usn)


def _uint_bytes(v: int) -> bytes:
    return v.to_bytes(max(1, (v.bit_length() + 7) // 8), "little")


def _sint_bytes(v: int) -> bytes:
    n = 1
    while not (-(1 << (8 * n - 1)) <= v < (1 << (8 * n - 1))):
        n += 1
    return v.to_bytes(n, "little", signed=True)


def encode_runlist(runs) -> bytes:
    """runs: [(lcn or None, nclusters)] in VCN order. Offsets are signed deltas to previous LCN."""
    out = bytearray()
    prev = 0
    for lcn, n in runs:
        assert n > 0
        lb = _uint_bytes(n)
        if lcn is None:
            out.append(len(lb))
            out += lb
        else:
            ob = _sint_bytes(lcn - prev)
            out.append((len(ob) << 4) | len(lb))
            out += lb + ob
            prev = lcn
    out.append(0)
    return bytes(out)


def decode_runlist(b: bytes, off: int = 0):
    runs, lcn = [], 0
    while off < len(b) and b[off]:
        h = b[off]
        ls, os_ = h & 0x0F, h >> 4
        n = int.from_bytes(b[off + 1:off + 1 + ls], "little")
        if os_:
            lcn += int.from_bytes(b[off + 1 + ls:off + 1 + ls + os_], "little", signed=True)
            runs.append((lcn, n))
        else:
            runs.append((None, n))
        off += 1 + ls + os_
    return runs


def attr_resident(atype: int, value: bytes, name: str = "", flags: int = 0, indexed: int = 0) -> bytearray:
    nb = name.encode("utf-16-le")
    voff = a8(0x18 + len(nb))
    length = a8(voff + len(value))
    b = bytearray(length)
    struct.pack_into("<IIBBHHHIHBB", b, 0, atype, length, 0, len(nb) // 2, 0x18, flags, 0,
                     len(value), voff, indexed, 0)
    b[0x18:0x18 + len(nb)] = nb
    b[voff:voff + len(value)] = value
    return b


def attr_nonresident(atype: int, runs, start_vcn: int, alloc: int, real: int, init: int,
                     name: str = "", flags: int = 0, comp_size: int | None = None, cu: int = 0) -> bytearray:
    nb = name.encode("utf-16-le")
    hl = 0x48 if flags & (ATTRF_COMPRESSED | ATTRF_SPARSE) else 0x40
    roff = a8(hl + len(nb))
    mp = encode_runlist(runs)
    length = a8(roff + len(mp))
    nclus = sum(n for _, n in runs)
    b = bytearray(length)
    struct.pack_into("<IIBBHHHQQHHIQQQ", b, 0, atype, length, 1, len(nb) // 2, hl, flags, 0,
                     start_vcn, start_vcn + nclus - 1, roff, cu, 0, alloc, real, init)
    if hl == 0x48:
        struct.pack_into("<Q", b, 0x40, comp_size or 0)
    b[hl:hl + len(nb)] = nb
    b[roff:roff + len(mp)] = mp
    return b


# --------------------------------------------------------------------------- LZNT1 (MS-XCA 2.5)

def _lznt1_split(pos: int) -> int:
    """Number of extra displacement bits for a token emitted at chunk offset `pos` (>= 1)."""
    lg, i = 0, pos - 1
    while i >= 0x10:
        lg += 1
        i >>= 1
    return lg


def lznt1_compress_chunk(data: bytes) -> bytes:
    """Compressed payload of one chunk (<= 4096 bytes), without the 2-byte chunk header. Greedy matcher."""
    out = bytearray()
    n, pos = len(data), 0
    heads = {}

    def insert(p):
        if p + 3 <= n:
            heads.setdefault(data[p:p + 3], []).append(p)

    while pos < n:
        flag_at = len(out)
        out.append(0)
        flags = 0
        for bit in range(8):
            if pos >= n:
                break
            best_len = best_disp = 0
            if pos >= 1 and pos + 3 <= n:
                lg = _lznt1_split(pos)
                max_len = min((0xFFF >> lg) + 3, n - pos)
                max_disp = 1 << (4 + lg)
                cands = heads.get(data[pos:pos + 3], ())
                for cand in reversed(cands[-48:]):
                    disp = pos - cand
                    if disp > max_disp:
                        break
                    ln = 3
                    while ln < max_len and data[cand + ln] == data[pos + ln]:
                        ln += 1
                    if ln > best_len:
                        best_len, best_disp = ln, disp
                        if ln == max_len:
                            break
            if best_len >= 3:
                lg = _lznt1_split(pos)
                out += struct.pack("<H", ((best_disp - 1) << (12 - lg)) | (best_len - 3))
                flags |= 1 << bit
                for k in range(best_len):
                    insert(pos + k)
                pos += best_len
            else:
                out.append(data[pos])
                insert(pos)
                pos += 1
        out[flag_at] = flags
    return bytes(out)


def lznt1_compress(data: bytes) -> bytes:
    """LZNT1 stream for one compression unit: 4 KiB chunks, each with a header; terminated by 0x0000."""
    out = bytearray()
    for off in range(0, len(data), 4096):
        ch = data[off:off + 4096]
        c = lznt1_compress_chunk(ch)
        if len(c) >= len(ch) or len(c) > 4096:
            # stored (uncompressed) chunk: always a full 4096 bytes (a short last chunk is zero padded)
            out += struct.pack("<H", 0x3000 | (4096 + 2 - 3)) + ch.ljust(4096, b"\0")
        else:
            out += struct.pack("<H", 0x8000 | 0x3000 | (len(c) + 2 - 3)) + c
    out += b"\0\0"
    return bytes(out)


def si_value(cr, m, mft, a, attrs, sec_id=0x100) -> bytes:
    return struct.pack("<QQQQIIIIIIQQ", cr, m, mft, a, attrs, 0, 0, 0, 0, sec_id, 0, 0)


def fn_value(parent_ref, times, alloc, real, flags, name, ns) -> bytes:
    nb = name.encode("utf-16-le")
    assert 0 < len(nb) // 2 <= 255, name
    cr, m, mft, a = times
    return struct.pack("<QQQQQQQIIBB", parent_ref, cr, m, mft, a, alloc, real, flags, 0,
                       len(nb) // 2, ns) + nb


def index_entry(ref: int, key: bytes, sub_vcn: int | None = None, last: bool = False) -> bytes:
    length = a8(0x10 + len(key)) + (8 if sub_vcn is not None else 0)
    flags = (1 if sub_vcn is not None else 0) | (2 if last else 0)
    b = bytearray(length)
    struct.pack_into("<QHHI", b, 0, ref, length, len(key), flags)
    b[0x10:0x10 + len(key)] = key
    if sub_vcn is not None:
        struct.pack_into("<Q", b, length - 8, sub_vcn)
    return bytes(b)


def index_end(sub_vcn: int | None = None) -> bytes:
    return index_entry(0, b"", sub_vcn, last=True)


def index_root_value(entries: bytes, large: bool, cpir: int, itype: int = AT_FN, collation: int = 1) -> bytes:
    hdr = struct.pack("<IIIB3x", itype, collation, INDEX_BLOCK, cpir & 0xFF)
    nh = struct.pack("<IIIB3x", 0x10, 0x10 + len(entries), 0x10 + len(entries), 1 if large else 0)
    return hdr + nh + entries


def indx_block(vcn: int, entries: bytes, leaf: bool, lsn: int, usn: int) -> bytes:
    assert 0x40 + len(entries) <= INDEX_BLOCK
    b = bytearray(INDEX_BLOCK)
    b[0:4] = b"INDX"
    struct.pack_into("<HHQQ", b, 4, 0x28, 1 + INDEX_BLOCK // SECTOR, lsn, vcn)
    struct.pack_into("<IIIB3x", b, 0x18, 0x28, 0x28 + len(entries), INDEX_BLOCK - 0x18, 0 if leaf else 1)
    b[0x40:0x40 + len(entries)] = entries
    apply_fixups(b, 0x28, 1 + INDEX_BLOCK // SECTOR, usn)
    return bytes(b)


def mft_record(recno, seq, flags, attrs, link=0, base_ref=0, lsn=0, usn=1, ids=None) -> bytes:
    b = bytearray(RECORD_SIZE)
    ids = list(range(len(attrs))) if ids is None else ids
    off = 0x38
    for a, i in zip(attrs, ids):
        a = bytearray(a)
        struct.pack_into("<H", a, 0x0E, i)
        if off + len(a) + 8 > RECORD_SIZE:
            raise ValueError(f"record {recno} overflows")
        b[off:off + len(a)] = a
        off += len(a)
    struct.pack_into("<I", b, off, ATTR_END)
    off += 8
    next_id = (max(ids) + 1) if ids else 0
    struct.pack_into("<4sHHQHHHHIIQHHI", b, 0, b"FILE", 0x30, 1 + RECORD_SIZE // SECTOR, lsn, seq, link,
                     0x38, flags, off, RECORD_SIZE, base_ref, next_id, 0, recno)
    apply_fixups(b, 0x30, 1 + RECORD_SIZE // SECTOR, usn)
    return bytes(b)


def al_entry(atype: int, vcn: int, ref: int, attr_id: int, name: str = "") -> bytes:
    nb = name.encode("utf-16-le")
    ln = a8(0x1A + len(nb))
    b = bytearray(ln)
    struct.pack_into("<IHBBQQH", b, 0, atype, ln, len(nb) // 2, 0x1A, vcn, ref, attr_id)
    b[0x1A:0x1A + len(nb)] = nb
    return bytes(b)


def enc_clusters(size: int, cs: int) -> int:
    if size >= cs:
        return size // cs
    return -(size.bit_length() - 1)


def boot_sector(start, total_sectors, cs, mft_lcn, mirr_lcn, serial) -> bytes:
    b = bytearray(512)
    b[0:3] = b"\xebR\x90"
    b[3:11] = b"NTFS    "
    struct.pack_into("<HBH", b, 0x0B, SECTOR, cs // SECTOR, 0)
    b[0x15] = 0xF8
    struct.pack_into("<HHI", b, 0x18, 63, 255, start // SECTOR)
    struct.pack_into("<I", b, 0x24, 0x00800080)
    struct.pack_into("<QQQ", b, 0x28, total_sectors, mft_lcn, mirr_lcn)
    struct.pack_into("<b", b, 0x40, enc_clusters(RECORD_SIZE, cs))
    struct.pack_into("<b", b, 0x44, enc_clusters(INDEX_BLOCK, cs))
    struct.pack_into("<Q", b, 0x48, serial)
    b[0x54:0x5A] = b"\xfa\x33\xc0\x8e\xd0\xbc"
    msg = b"\r\nA disk read error occurred\x00\r\nBOOTMGR is missing\x00\r\nBOOTMGR is compressed\x00\r\nPress Ctrl+Alt+Del to restart\r\n\x00"
    b[0x18A:0x18A + len(msg)] = msg
    b[510:512] = b"\x55\xaa"
    return bytes(b)


def chs(lba: int) -> bytes:
    if lba >= 1024 * 255 * 63:
        return b"\xfe\xff\xff"
    c, rem = divmod(lba, 255 * 63)
    h, s = divmod(rem, 63)
    return bytes([h, (s + 1) | ((c >> 2) & 0xC0), c & 0xFF])


def mbr_sector(parts, disk_sig) -> bytes:
    b = bytearray(512)
    struct.pack_into("<I", b, 0x1B8, disk_sig)
    for i, (boot, ptype, lba, count) in enumerate(parts):
        e = 0x1BE + 16 * i
        b[e] = 0x80 if boot else 0
        b[e + 1:e + 4] = chs(lba)
        b[e + 4] = ptype
        b[e + 5:e + 8] = chs(lba + count - 1)
        struct.pack_into("<II", b, e + 8, lba, count)
    b[510:512] = b"\x55\xaa"
    return bytes(b)


ATTRDEF = [
    ("$STANDARD_INFORMATION", 0x10, 0, 0x40, 0x30, 0x48),
    ("$ATTRIBUTE_LIST", 0x20, 0, 0x80, 0, -1),
    ("$FILE_NAME", 0x30, 1, 0x42, 0x44, 0x242),
    ("$OBJECT_ID", 0x40, 0, 0x40, 0, 0x100),
    ("$SECURITY_DESCRIPTOR", 0x50, 0, 0x80, 0, -1),
    ("$VOLUME_NAME", 0x60, 0, 0x40, 2, 0x100),
    ("$VOLUME_INFORMATION", 0x70, 0, 0x40, 0xC, 0xC),
    ("$DATA", 0x80, 0, 0x00, 0, -1),
    ("$INDEX_ROOT", 0x90, 0, 0x40, 0, -1),
    ("$INDEX_ALLOCATION", 0xA0, 0, 0x80, 0, -1),
    ("$BITMAP", 0xB0, 0, 0x80, 0, -1),
    ("$REPARSE_POINT", 0xC0, 0, 0x80, 0, 0x4000),
    ("$EA_INFORMATION", 0xD0, 0, 0x40, 8, 8),
    ("$EA", 0xE0, 0, 0x00, 0, 0x10000),
    ("$LOGGED_UTILITY_STREAM", 0x100, 0, 0x80, 0, 0x10000),
]


def attrdef_bytes() -> bytes:
    out = bytearray()
    for name, t, coll, flags, mn, mx in ATTRDEF:
        nb = name.encode("utf-16-le").ljust(128, b"\0")
        out += nb + struct.pack("<IIIIqq", t, 0, coll, flags, mn, mx)
    return bytes(out.ljust(0xA00, b"\0"))


def logfile_bytes(size: int) -> bytes:
    """Fresh $LogFile: two RSTR restart pages, remainder 0xFF (as after format / ntfs-3g reset)."""
    b = bytearray(b"\xff" * size)
    for po in (0, 4096):
        p = bytearray(4096)
        p[0:4] = b"RSTR"
        struct.pack_into("<HHQIIHhh", p, 4, 0x1E, 9, 0, 4096, 4096, 0x30, 1, 1)
        # restart area: current LSN, log clients, client free list, client in-use list, flags(clean)
        struct.pack_into("<QHHHHIHHQIHHI", p, 0x30, 0, 1, 0xFFFF, 0, 0x0002, 44, 0x40, 0x40,
                         size, 0, 0x30, 0x40, 1)
        apply_fixups(p, 0x1E, 9, 1)
        b[po:po + 4096] = p
    return bytes(b)


# --------------------------------------------------------------------------- tree model

class Node:
    __slots__ = ("name", "is_dir", "parent", "children", "data", "layout", "pieces", "sparse_pattern",
                 "explicit_runs", "init_size", "garbage_tail", "ns_pref", "dos_name", "ns", "ads",
                 "si_attrs", "times", "fn_times", "note", "recno", "seq", "ext_recno", "ext_seq", "runs",
                 "fns", "index", "ia_runs", "resident", "nclusters", "split_at", "ext", "system", "info",
                 "deleted", "efs", "stored", "cu_plan", "cu_gap")

    def __init__(self, name, is_dir=False, parent=None, data=b"", layout="auto", ns_pref=None):
        self.name = name
        self.is_dir = is_dir
        self.parent = parent
        self.children = []
        self.data = data
        self.layout = layout
        self.pieces = 0
        self.sparse_pattern = None
        self.explicit_runs = None
        self.init_size = None
        self.garbage_tail = False
        self.ns_pref = ns_pref
        self.dos_name = None
        self.ns = NS_WIN32
        self.ads = []
        self.si_attrs = 0 if is_dir else FA_ARCHIVE
        self.times = None
        self.fn_times = None
        self.note = ""
        self.recno = -1
        self.seq = 1
        self.ext_recno = -1
        self.ext_seq = 1
        self.runs = []
        self.fns = []
        self.index = None
        self.ia_runs = []
        self.resident = False
        self.nclusters = 0
        self.split_at = 0
        self.ext = ""
        self.system = False
        self.info = {}
        self.deleted = False   # record written with in-use flag clear, clusters freed in $Bitmap
        self.efs = False       # $DATA flagged encrypted (0x4000), content = raw stored bytes
        self.stored = None     # on-disk VCN image when it differs from `data` (compressed)
        self.cu_plan = None    # compressed: [(kind, payload)] per compression unit
        self.cu_gap = 0        # compressed: leave gaps between CUs (fragmentation)
        if parent is not None:
            parent.children.append(self)

    @property
    def ref(self) -> int:
        return self.recno | (self.seq << 48)

    def path(self) -> str:
        parts, n = [], self
        while n.parent is not None and n.parent is not n:
            parts.append(n.name)
            n = n.parent
        return "/".join(reversed(parts))


class IEntry:
    __slots__ = ("ckey", "ref", "key", "child", "ns", "name")

    def __init__(self, name, ns, ref, key, child=None):
        self.ckey = collate_key(name)
        self.ref, self.key, self.child, self.ns, self.name = ref, key, child, ns, name


DOS_OK = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789$%'-_@~`!(){}^#&")
DOS_OK_TR = DOS_OK | set("ÇĞİÖŞÜ")  # Turkish OEM code page 857 keeps these in short names


def is_valid_83(name: str) -> bool:
    if name in (".", ".."):
        return False
    if name.count(".") > 1:
        return False
    base, _, ext = name.partition(".")
    if not (1 <= len(base) <= 8 and len(ext) <= 3):
        return False
    if "." in name and not ext:
        return False
    return all(c in DOS_OK for c in base + ext)


def make_dos_name(name: str, used: set) -> str:
    t = upcase_table()
    up = "".join(chr(t[ord(c)]) if ord(c) < 0x10000 else "_" for c in name)
    if "." in up[1:]:
        base, ext = up.rsplit(".", 1)
    else:
        base, ext = up, ""

    def clean(s):
        return "".join(c if c in DOS_OK_TR else ("" if c in " ." else "_") for c in s)

    b, e = clean(base) or "_", clean(ext)[:3]
    for i in range(1, 1_000_000):
        tail = f"~{i}"
        cand = b[:8 - len(tail)] + tail + ("." + e if e else "")
        if cand.upper() not in used:
            used.add(cand.upper())
            return cand
    raise RuntimeError("dos name")


# --------------------------------------------------------------------------- disk

class Disk:
    def __init__(self, size: int):
        self.size = size
        self.buf = bytearray(size)
        self.log = None
        self.dry = False

    def write(self, off: int, data) -> None:
        n = len(data)
        if off < 0 or off + n > self.size:
            raise ValueError(f"write outside image: {off}+{n}")
        if not self.dry:
            self.buf[off:off + n] = data
        if self.log is not None:
            self.log.append((off, off + n))


# --------------------------------------------------------------------------- volume builder

class Volume:
    def __init__(self, disk: Disk, *, start, part_sectors, cluster_size, serial, label, fmt_time, seed_tag,
                 mft_extents, mftmirr_lcn, logfile_lcn, logfile_size, meta_hint, data_hint, role, name,
                 logfile_fill=None):
        assert cluster_size in (512, 1024, 2048, 4096)
        self.disk = disk
        self.start = start
        self.part_sectors = part_sectors
        self.total_sectors = part_sectors - 1
        self.cs = cluster_size
        self.nclusters = self.total_sectors * SECTOR // cluster_size
        self.serial = serial
        self.label = label
        self.fmt_time = fmt_time
        self.rng = random.Random(seed_tag)
        self.mft_extents = list(mft_extents)
        self.mft_records = sum(n for _, n in self.mft_extents) * cluster_size // RECORD_SIZE
        self.mftmirr_lcn = mftmirr_lcn
        self.logfile_lcn = logfile_lcn
        self.logfile_size = logfile_size
        self.meta_hint = meta_hint
        self.ptr = data_hint
        self.role = role
        self.name = name
        self.cpb = INDEX_BLOCK // cluster_size  # clusters per index block (also VCNs per block)
        self.bm = bytearray(self.nclusters)
        self.records = {}
        self.lsn = 0x100000 + self.rng.randrange(0x100000)
        self.user_nodes = []
        self.after = defaultdict(list)
        self.root = Node(".", is_dir=True)
        self.root.recno, self.root.seq, self.root.system = 5, 5, True
        self.root.si_attrs = FA_HIDDEN | FA_SYSTEM
        self.root.times = (fmt_time,) * 4
        self.sysinfo = {}
        self.logfile_fill = logfile_fill

    # --- geometry
    def lcn_off(self, lcn: int) -> int:
        return self.start + lcn * self.cs

    def record_offset(self, recno: int) -> int:
        byte = recno * RECORD_SIZE
        vcn, within = divmod(byte, self.cs)
        for lcn, n in self.mft_extents:
            if vcn < n:
                return self.lcn_off(lcn + vcn) + within
            vcn -= n
        raise ValueError(f"record {recno} beyond MFT")

    def next_lsn(self) -> int:
        self.lsn += self.rng.randint(0x40, 0x4000)
        return self.lsn

    def usn(self) -> int:
        return self.rng.randint(1, 0xFFFE)

    # --- cluster allocation
    def alloc_at(self, lcn: int, n: int) -> int:
        if lcn < 0 or lcn + n > self.nclusters or any(self.bm[lcn:lcn + n]):
            raise ValueError(f"{self.name}: clusters {lcn}+{n} not free")
        self.bm[lcn:lcn + n] = b"\x01" * n
        return lcn

    def alloc_next(self, n: int, hint: int) -> int:
        pat = b"\x00" * n
        i = self.bm.find(pat, min(max(hint, 0), self.nclusters))
        if i < 0:
            i = self.bm.find(pat, 0)
        if i < 0:
            raise ValueError(f"{self.name}: volume full ({n} clusters)")
        return self.alloc_at(i, n)

    # --- user tree
    def set_users(self, order, first_recno=64, seq_override=None) -> None:
        self.user_nodes = list(order)
        r = first_recno
        for n in order:
            n.recno, n.seq = r, self.rng.randint(1, 6)
            if seq_override and r in seq_override:
                n.seq = seq_override[r]
            r += 1
            if n.layout == "attrlist":
                n.ext_recno, n.ext_seq = r, self.rng.randint(1, 6)
                r += 1
        if r > self.mft_records:
            raise ValueError(f"{self.name}: MFT too small ({r} > {self.mft_records})")

    # --- build steps
    def _assign_names(self, d: Node) -> None:
        used = set()
        for c in d.children:
            if c.ns_pref is None and is_valid_83(c.name):
                c.ns = NS_WIN32DOS
                used.add(c.name.upper())
        for c in d.children:
            if c.ns_pref is not None:
                c.ns = c.ns_pref
            elif c.ns != NS_WIN32DOS:
                c.ns = NS_WIN32
                c.dos_name = make_dos_name(c.name, used)

    def _fn_list(self, n: Node, alloc: int, real: int):
        flags = n.si_attrs | (FN_DIR_FLAG if n.is_dir else 0)
        times = n.fn_times or (n.times[0],) * 4
        pref = n.parent.ref
        out = [(n.name, n.ns, fn_value(pref, times, alloc, real, flags, n.name, n.ns))]
        if n.dos_name:
            out.append((n.dos_name, NS_DOS, fn_value(pref, times, alloc, real, flags, n.dos_name, NS_DOS)))
        return out

    def _prepare_file(self, n: Node) -> None:
        cs = self.cs
        size = len(n.data)
        ads_len = sum(len(attr_resident(AT_DATA, v, nm)) for nm, v in n.ads)
        fn_len = 0x18 + 0x42 + 2 * u16len(n.name) + (0x18 + 0x42 + 2 * u16len(n.dos_name) if n.dos_name else 0)
        avail = RECORD_SIZE - 0x38 - 8 - 0x60 - a8(fn_len) - 16 - ads_len - 0x18
        if n.layout == "auto":
            n.layout = "resident" if size <= min(avail, 700) else "contiguous"
        if n.layout == "resident":
            assert size <= avail, (n.path(), size, avail)
            n.resident = True
            alloc, real = a8(size), size
        else:
            if n.layout == "compressed":
                ucu = 16 * cs  # compression unit 4 -> 16 clusters
                plan = []
                for off in range(0, size, ucu):
                    unit = n.data[off:off + ucu]
                    if not unit.strip(b"\0"):
                        plan.append(("sparse", b""))
                        continue
                    c = lznt1_compress(unit)
                    if cdiv(len(c), cs) < 16:
                        plan.append(("comp", c))
                    else:
                        plan.append(("raw", unit.ljust(ucu, b"\0")))
                n.cu_plan = plan
                n.nclusters = 16 * len(plan)
            elif n.explicit_runs:
                n.nclusters = sum(c for _, c in n.explicit_runs)
            elif n.sparse_pattern:
                n.nclusters = sum(c for _, c in n.sparse_pattern)
            else:
                n.nclusters = cdiv(size, cs)
            assert n.nclusters * cs >= size and n.nclusters > 0, n.path()
            alloc, real = n.nclusters * cs, size
        n.fns = self._fn_list(n, alloc, real)

    def _plan_index(self, d: Node, entries, other_len: int) -> None:
        entries.sort(key=lambda e: e.ckey)
        eb = [index_entry(e.ref, e.key) for e in entries]
        fixed = 0x38 + 8 + other_len + 0x40  # IR attr header+name, IR header, node header
        if fixed + sum(map(len, eb)) + 0x10 <= RECORD_SIZE:
            d.index = dict(resident=True, root_bytes=b"".join(eb) + index_end(), root_entries=entries, blocks=[])
            return
        cap = INDEX_BLOCK - 0x40
        fill = self.rng.uniform(0.62, 0.95) * cap
        leaves, used = [[]], 0x10
        for e, b in zip(entries, eb):
            if leaves[-1] and used + len(b) > fill:
                leaves.append([])
                used = 0x10
            leaves[-1].append((e, b))
            used += len(b)
        seps = []
        for i in range(len(leaves) - 1):
            seps.append(leaves[i].pop())
            assert leaves[i]
        nleaf, vpb = len(leaves), self.cpb
        sep_bytes = [index_entry(e.ref, e.key, sub_vcn=i * vpb) for i, (e, _) in enumerate(seps)]
        end_sub = index_end((nleaf - 1) * vpb)
        root_avail = RECORD_SIZE - fixed - a8(0x48 + 7 * (nleaf + 1) + 1) - 0x28
        blocks = [dict(b=i, leaf=True, entries=[e for e, _ in L], bytes=b"".join(x for _, x in L) + index_end())
                  for i, L in enumerate(leaves)]
        if not seps:
            root_bytes, root_entries = index_end(0), []
        elif sum(map(len, sep_bytes)) + len(end_sub) <= root_avail:
            root_bytes, root_entries = b"".join(sep_bytes) + end_sub, [e for e, _ in seps]
        else:
            inner = b"".join(sep_bytes) + end_sub
            blocks.append(dict(b=nleaf, leaf=False, entries=[e for e, _ in seps], bytes=inner))
            root_bytes, root_entries = index_end(nleaf * vpb), []
        for blk in blocks:
            assert 0x40 + len(blk["bytes"]) <= INDEX_BLOCK, d.path()
        d.index = dict(resident=False, root_bytes=root_bytes, root_entries=root_entries, blocks=blocks)

    def _dir_entries(self, d: Node):
        ents = []
        for c in d.children:
            if c.deleted:
                continue
            for nm, ns, key in c.fns:
                ents.append(IEntry(nm, ns, c.ref, key, c))
        return ents

    def _alloc_block(self, d: Node, b: int) -> None:
        lcn = self.alloc_next(self.cpb, self.ptr)
        self.ptr = lcn + self.cpb
        if d.ia_runs and d.ia_runs[-1][0] + d.ia_runs[-1][1] == lcn:
            d.ia_runs[-1] = (d.ia_runs[-1][0], d.ia_runs[-1][1] + self.cpb)
        else:
            d.ia_runs.append((lcn, self.cpb))

    def _alloc_meta_block(self, d: Node) -> None:
        for _ in d.index["blocks"]:
            lcn = self.alloc_next(self.cpb, self.meta_hint)
            self.meta_hint = lcn + self.cpb
            if d.ia_runs and d.ia_runs[-1][0] + d.ia_runs[-1][1] == lcn:
                d.ia_runs[-1] = (d.ia_runs[-1][0], d.ia_runs[-1][1] + self.cpb)
            else:
                d.ia_runs.append((lcn, self.cpb))

    def _alloc_data(self, n: Node) -> None:
        if n.resident:
            return
        rng = self.rng
        if n.cu_plan is not None:
            runs = []
            stored = bytearray(n.nclusters * self.cs)
            for i, (kind, payload) in enumerate(n.cu_plan):
                if kind == "sparse":
                    runs.append((None, 16))
                    continue
                k = cdiv(len(payload), self.cs)
                lcn = self.alloc_next(k, self.ptr + (rng.randint(3, 40) if n.cu_gap and i else 0))
                self.ptr = lcn + k
                runs.append((lcn, k))
                if k < 16:
                    runs.append((None, 16 - k))
                stored[i * 16 * self.cs:i * 16 * self.cs + len(payload)] = payload
            n.stored = bytes(stored)
        elif n.explicit_runs:
            runs = list(n.explicit_runs)
        elif n.sparse_pattern:
            runs = []
            for is_data, c in n.sparse_pattern:
                if is_data:
                    lcn = self.alloc_next(c, self.ptr)
                    self.ptr = lcn + c
                    runs.append((lcn, c))
                else:
                    runs.append((None, c))
        elif n.layout in ("fragmented", "attrlist"):
            k = max(2, min(n.pieces, n.nclusters))
            cuts = sorted(rng.sample(range(1, n.nclusters), k - 1))
            sizes = [b - a for a, b in zip([0] + cuts, cuts + [n.nclusters])]
            perm = list(range(k))
            while perm == sorted(perm):
                rng.shuffle(perm)
            lcns = [0] * k
            for idx in perm:
                lcn = self.alloc_next(sizes[idx], self.ptr + rng.randint(1, 9))
                self.ptr = lcn + sizes[idx]
                lcns[idx] = lcn
            runs = list(zip(lcns, sizes))
        else:
            lcn = self.alloc_next(n.nclusters, self.ptr)
            self.ptr = lcn + n.nclusters
            runs = [(lcn, n.nclusters)]
        merged = []
        for lcn, c in runs:
            if merged and lcn is not None and merged[-1][0] is not None and merged[-1][0] + merged[-1][1] == lcn:
                merged[-1] = (merged[-1][0], merged[-1][1] + c)
            elif merged and lcn is None and merged[-1][0] is None:
                merged[-1] = (None, merged[-1][1] + c)
            else:
                merged.append((lcn, c))
        n.runs = merged
        if n.layout == "attrlist":
            assert len(merged) >= 2
            n.split_at = n.split_at or max(1, len(merged) // 2)

    # --- record serialisation
    def _sys_record(self, recno, seq, name, extra_attrs, flags=0x01, size_alloc=(0, 0), parent=None,
                    si_attrs=FA_HIDDEN | FA_SYSTEM, ids=None):
        t = (self.fmt_time,) * 4
        pref = parent if parent is not None else (5 | (5 << 48))
        fnv = fn_value(pref, t, size_alloc[0], size_alloc[1], si_attrs | (FN_DIR_FLAG if flags & 2 else 0),
                       name, NS_WIN32DOS)
        attrs = [attr_resident(AT_SI, si_value(*t, si_attrs, 0x100)), attr_resident(AT_FN, fnv, indexed=1)]
        attrs += extra_attrs
        return fnv, attrs

    def _dir_index_attrs(self, d: Node, cpir: int, name="$I30", itype=AT_FN, collation=1):
        idx = d.index
        out = [attr_resident(AT_IR, index_root_value(idx["root_bytes"], not idx["resident"], cpir, itype, collation),
                             name)]
        if not idx["resident"]:
            nb = len(idx["blocks"])
            size = nb * INDEX_BLOCK
            out.append(attr_nonresident(AT_IA, d.ia_runs, 0, size, size, size, name))
            bits = bytearray(a8(cdiv(nb, 8)))
            for i in range(nb):
                bits[i // 8] |= 1 << (i % 8)
            out.append(attr_resident(AT_BITMAP, bytes(bits), name))
        return out

    def _user_record(self, n: Node) -> None:
        si = attr_resident(AT_SI, si_value(*n.times, n.si_attrs, 0x100 + (n.recno % 7)))
        fns = [attr_resident(AT_FN, key, indexed=1) for _, _, key in n.fns]
        link = len(n.fns)
        lsn, usn = self.next_lsn(), self.usn()
        if n.is_dir:
            attrs = [si] + fns + self._dir_index_attrs(n, self.cpb)
            self.records[n.recno] = mft_record(n.recno, n.seq, 0x03, attrs, link, 0, lsn, usn)
            return
        size = len(n.data)
        ads = [attr_resident(AT_DATA, v, nm) for nm, v in n.ads]
        if n.resident:
            attrs = [si] + fns + [attr_resident(AT_DATA, n.data)] + ads
            self.records[n.recno] = mft_record(n.recno, n.seq, 0x01, attrs, link, 0, lsn, usn)
            return
        alloc = n.nclusters * self.cs
        init = n.init_size if n.init_size is not None else size
        sparse = any(l is None for l, _ in n.runs)
        flags = ATTRF_SPARSE if (sparse and n.layout == "sparse") else 0
        cu = 0
        if n.layout == "compressed":
            flags, cu = ATTRF_COMPRESSED, 4
        if n.efs:
            flags |= ATTRF_ENCRYPTED
        comp = sum(c for l, c in n.runs if l is not None) * self.cs
        if n.layout != "attrlist":
            data = attr_nonresident(AT_DATA, n.runs, 0, alloc, size, init, "", flags, comp, cu)
            attrs = [si] + fns + [data] + ads
            if n.efs:
                attrs.append(attr_resident(AT_LUS, efs_blob(n.path()), "$EFS"))
            if n.deleted:  # Windows clears the in-use flag and bumps the sequence number on delete
                self.records[n.recno] = mft_record(n.recno, (n.seq + 1) & 0xFFFF, 0x00, attrs, link, 0, lsn, usn)
            else:
                self.records[n.recno] = mft_record(n.recno, n.seq, 0x01, attrs, link, 0, lsn, usn)
            return
        r0, r1 = n.runs[:n.split_at], n.runs[n.split_at:]
        vcn1 = sum(c for _, c in r0)
        d0 = attr_nonresident(AT_DATA, r0, 0, alloc, size, init)
        d1 = attr_nonresident(AT_DATA, r1, vcn1, 0, 0, 0)
        ext_ref = n.ext_recno | (n.ext_seq << 48)
        k = len(fns)
        id_si, id_fns, id_d0 = 0, list(range(1, k + 1)), k + 1
        id_ads = list(range(k + 2, k + 2 + len(ads)))
        id_al = k + 2 + len(ads)
        al = [al_entry(AT_SI, 0, n.ref, id_si)]
        al += [al_entry(AT_FN, 0, n.ref, i) for i in id_fns]
        al += [al_entry(AT_DATA, 0, n.ref, id_d0), al_entry(AT_DATA, vcn1, ext_ref, 0)]
        al += [al_entry(AT_DATA, 0, n.ref, i, nm) for i, (nm, _) in zip(id_ads, n.ads)]
        attrs = [si, attr_resident(AT_AL, b"".join(al))] + fns + [d0] + ads
        ids = [id_si, id_al] + id_fns + [id_d0] + id_ads
        self.records[n.recno] = mft_record(n.recno, n.seq, 0x01, attrs, link, 0, lsn, usn, ids)
        self.records[n.ext_recno] = mft_record(n.ext_recno, n.ext_seq, 0x01, [d1], 0, n.ref,
                                               self.next_lsn(), self.usn(), [0])

    # --- the whole thing
    def build(self) -> None:
        cs, rng, ft0 = self.cs, self.rng, self.fmt_time
        t4 = (ft0,) * 4
        # 1. fixed metadata
        boot_cl = cdiv(8192, cs)
        self.alloc_at(0, boot_cl)
        for lcn, n in self.mft_extents:
            self.alloc_at(lcn, n)
        mirr_cl = cdiv(4 * RECORD_SIZE, cs)
        self.alloc_at(self.mftmirr_lcn, mirr_cl)
        log_cl = self.logfile_size // cs
        self.alloc_at(self.logfile_lcn, log_cl)
        mftbm_size = a8(cdiv(self.mft_records, 8))
        mftbm_cl = cdiv(mftbm_size, cs)
        mftbm_lcn = self.alloc_next(mftbm_cl, self.meta_hint)
        attrdef_cl = cdiv(0xA00, cs)
        attrdef_lcn = self.alloc_next(attrdef_cl, mftbm_lcn + mftbm_cl)
        bitmap_size = a8(cdiv(self.nclusters, 8))
        bitmap_cl = cdiv(bitmap_size, cs)
        bitmap_lcn = self.alloc_next(bitmap_cl, attrdef_lcn + attrdef_cl)
        upcase_cl = 131072 // cs
        upcase_lcn = self.alloc_next(upcase_cl, bitmap_lcn + bitmap_cl)
        self.meta_hint = upcase_lcn + upcase_cl
        for n in self.user_nodes:
            if n.explicit_runs:
                for lcn, c in n.explicit_runs:
                    if lcn is not None:
                        self.alloc_at(lcn, c)

        # 2. names, sizes, $FILE_NAME values
        for d in [self.root] + [n for n in self.user_nodes if n.is_dir]:
            self._assign_names(d)
        for n in self.user_nodes:
            if n.is_dir:
                n.fns = self._fn_list(n, 0, 0)
            else:
                self._prepare_file(n)

        # system file FN values (needed for root index)
        mft_size = self.mft_records * RECORD_SIZE
        sysdefs = [  # recno, seq, name, (alloc, real)
            (0, 1, "$MFT", (mft_size, mft_size)), (1, 1, "$MFTMirr", (mirr_cl * cs, 4 * RECORD_SIZE)),
            (2, 2, "$LogFile", (self.logfile_size, self.logfile_size)), (3, 3, "$Volume", (0, 0)),
            (4, 4, "$AttrDef", (attrdef_cl * cs, 0xA00)), (6, 6, "$Bitmap", (bitmap_cl * cs, bitmap_size)),
            (7, 7, "$Boot", (boot_cl * cs, 8192)), (8, 8, "$BadClus", (0, 0)), (9, 9, "$Secure", (0, 0)),
            (10, 10, "$UpCase", (upcase_cl * cs, 131072)), (11, 11, "$Extend", (0, 0)),
        ]
        root_entries = []
        sys_fn = {}
        for recno, seq, nm, sa in sysdefs:
            dirf = FN_DIR_FLAG if recno == 11 else 0
            key = fn_value(5 | (5 << 48), t4, sa[0], sa[1], FA_HIDDEN | FA_SYSTEM | dirf, nm, NS_WIN32DOS)
            sys_fn[recno] = key
            root_entries.append(IEntry(nm, NS_WIN32DOS, recno | (seq << 48), key))
        root_fn = fn_value(5 | (5 << 48), t4, 0, 0, FA_HIDDEN | FA_SYSTEM | FN_DIR_FLAG, ".", NS_WIN32DOS)
        root_entries.append(IEntry(".", NS_WIN32DOS, 5 | (5 << 48), root_fn))
        root_entries += self._dir_entries(self.root)
        self.root.fns = [(".", NS_WIN32DOS, root_fn)]

        # 3. index plans
        si_len = 0x60
        self._plan_index(self.root, root_entries, si_len + a8(0x18 + len(root_fn)))
        for d in self.user_nodes:
            if d.is_dir:
                self._plan_index(d, self._dir_entries(d), si_len + sum(a8(0x18 + len(k)) for _, _, k in d.fns))
        ext_children = [(24, "$Quota", [("$O", 0x11), ("$Q", 0x10)]), (25, "$ObjId", [("$O", 0x13)]),
                        (26, "$Reparse", [("$R", 0x13)])]
        ext_node = Node("$Extend", is_dir=True)
        ext_node.recno, ext_node.seq = 11, 11
        ext_ents = []
        ext_fns = {}
        for recno, nm, _ in ext_children:
            key = fn_value(11 | (11 << 48), t4, 0, 0, FA_HIDDEN | FA_SYSTEM | 0x20000000, nm, NS_WIN32DOS)
            ext_fns[recno] = key
            ext_ents.append(IEntry(nm, NS_WIN32DOS, recno | (1 << 48), key))
        self._plan_index(ext_node, ext_ents, si_len + a8(0x18 + len(sys_fn[11])))
        assert ext_node.index["resident"]
        self._alloc_meta_block(self.root)

        # 4. data + INDX allocation in creation order
        for d in self.user_nodes:
            if d.is_dir and not d.index["resident"]:
                kids = [c for c in self.user_nodes if c.parent is d]
                nb = len(d.index["blocks"])
                for b in range(nb):
                    t = min(len(kids) - 1, (b * len(kids)) // nb)
                    self.after[kids[t]].append((d, b))
        for n in self.user_nodes:
            if not n.is_dir:
                self._alloc_data(n)
            for d, b in self.after.get(n, []):
                self._alloc_block(d, b)
        for d in self.user_nodes:
            if d.is_dir and not d.index["resident"]:
                assert sum(c for _, c in d.ia_runs) == len(d.index["blocks"]) * self.cpb
        self.deleted_ranges = []
        for n in self.user_nodes:
            if n.deleted:
                assert not n.is_dir
                for lcn, c in n.runs:
                    if lcn is not None:
                        self.bm[lcn:lcn + c] = bytes(c)
                        self.deleted_ranges.append([self.lcn_off(lcn), self.lcn_off(lcn + c)])

        # 5. records
        cpir = self.cpb
        R = self.records
        mft_bitmap_attr = attr_nonresident(AT_BITMAP, [(mftbm_lcn, mftbm_cl)], 0, mftbm_cl * cs, mftbm_size,
                                           mftbm_size)
        _, a = self._sys_record(0, 1, "$MFT", [
            attr_nonresident(AT_DATA, self.mft_extents, 0, mft_size, mft_size, mft_size), mft_bitmap_attr],
            size_alloc=(mft_size, mft_size))
        R[0] = mft_record(0, 1, 0x01, a, 1, 0, self.next_lsn(), self.usn())
        _, a = self._sys_record(1, 1, "$MFTMirr", [
            attr_nonresident(AT_DATA, [(self.mftmirr_lcn, mirr_cl)], 0, mirr_cl * cs, 4 * RECORD_SIZE,
                             4 * RECORD_SIZE)], size_alloc=(mirr_cl * cs, 4 * RECORD_SIZE))
        R[1] = mft_record(1, 1, 0x01, a, 1, 0, self.next_lsn(), self.usn())
        _, a = self._sys_record(2, 2, "$LogFile", [
            attr_nonresident(AT_DATA, [(self.logfile_lcn, log_cl)], 0, self.logfile_size, self.logfile_size,
                             self.logfile_size)], size_alloc=(self.logfile_size, self.logfile_size))
        R[2] = mft_record(2, 2, 0x01, a, 1, 0, self.next_lsn(), self.usn())
        volname = self.label.encode("utf-16-le")
        _, a = self._sys_record(3, 3, "$Volume", [
            attr_resident(AT_VOLNAME, volname), attr_resident(AT_VOLINFO, struct.pack("<QBBH", 0, 3, 1, 0)),
            attr_resident(AT_DATA, b"")])
        R[3] = mft_record(3, 3, 0x01, a, 1, 0, self.next_lsn(), self.usn())
        _, a = self._sys_record(4, 4, "$AttrDef", [
            attr_nonresident(AT_DATA, [(attrdef_lcn, attrdef_cl)], 0, attrdef_cl * cs, 0xA00, 0xA00)],
            size_alloc=(attrdef_cl * cs, 0xA00))
        R[4] = mft_record(4, 4, 0x01, a, 1, 0, self.next_lsn(), self.usn())
        root_attrs = [attr_resident(AT_SI, si_value(*t4, FA_HIDDEN | FA_SYSTEM, 0x100)),
                      attr_resident(AT_FN, root_fn, indexed=1)] + self._dir_index_attrs(self.root, cpir)
        R[5] = mft_record(5, 5, 0x03, root_attrs, 1, 0, self.next_lsn(), self.usn())
        _, a = self._sys_record(6, 6, "$Bitmap", [
            attr_nonresident(AT_DATA, [(bitmap_lcn, bitmap_cl)], 0, bitmap_cl * cs, bitmap_size, bitmap_size)],
            size_alloc=(bitmap_cl * cs, bitmap_size))
        R[6] = mft_record(6, 6, 0x01, a, 1, 0, self.next_lsn(), self.usn())
        _, a = self._sys_record(7, 7, "$Boot", [
            attr_nonresident(AT_DATA, [(0, boot_cl)], 0, boot_cl * cs, 8192, 8192)],
            size_alloc=(boot_cl * cs, 8192))
        R[7] = mft_record(7, 7, 0x01, a, 1, 0, self.next_lsn(), self.usn())
        vs = self.nclusters * cs
        _, a = self._sys_record(8, 8, "$BadClus", [
            attr_resident(AT_DATA, b""), attr_nonresident(AT_DATA, [(None, self.nclusters)], 0, vs, vs, vs, "$Bad")])
        R[8] = mft_record(8, 8, 0x01, a, 1, 0, self.next_lsn(), self.usn())
        sec_extra = [attr_resident(AT_DATA, b"", "$SDS"),
                     attr_resident(AT_IR, index_root_value(index_end(), False, cpir, 0, 0x12), "$SDH"),
                     attr_resident(AT_IR, index_root_value(index_end(), False, cpir, 0, 0x10), "$SII")]
        _, a = self._sys_record(9, 9, "$Secure", sec_extra)
        R[9] = mft_record(9, 9, 0x09, a, 1, 0, self.next_lsn(), self.usn())
        _, a = self._sys_record(10, 10, "$UpCase", [
            attr_nonresident(AT_DATA, [(upcase_lcn, upcase_cl)], 0, upcase_cl * cs, 131072, 131072)],
            size_alloc=(upcase_cl * cs, 131072))
        R[10] = mft_record(10, 10, 0x01, a, 1, 0, self.next_lsn(), self.usn())
        _, a = self._sys_record(11, 11, "$Extend", self._dir_index_attrs(ext_node, cpir))
        R[11] = mft_record(11, 11, 0x03, a, 1, 0, self.next_lsn(), self.usn())
        for recno, nm, idxs in ext_children:
            extra = [attr_resident(AT_IR, index_root_value(index_end(), False, cpir, 0, coll), iname)
                     for iname, coll in idxs]
            attrs = [attr_resident(AT_SI, si_value(*t4, FA_HIDDEN | FA_SYSTEM | 0x20000000, 0x100)),
                     attr_resident(AT_FN, ext_fns[recno], indexed=1)] + extra
            R[recno] = mft_record(recno, 1, 0x0D, attrs, 1, 0, self.next_lsn(), self.usn())
        for n in self.user_nodes:
            self._user_record(n)

        # 6. write everything
        W = self.disk.write
        bs = boot_sector(self.start, self.total_sectors, cs, self.mft_extents[0][0], self.mftmirr_lcn, self.serial)
        W(self.lcn_off(0), bs + bytes(8192 - 512))
        W(self.start + self.total_sectors * SECTOR, bs)
        for recno in range(self.mft_records):
            rec = R.get(recno)
            if rec is None:
                seq = recno if 12 <= recno < 16 else (0 if recno >= 27 else 1)
                rec = mft_record(recno, seq, 0, [], 0, 0, 0, self.usn())
                R[recno] = rec
            W(self.record_offset(recno), rec)
        W(self.lcn_off(self.mftmirr_lcn), b"".join(R[i] for i in range(4)).ljust(mirr_cl * cs, b"\0"))
        W(self.lcn_off(self.logfile_lcn), self.logfile_fill if self.logfile_fill is not None
          else logfile_bytes(self.logfile_size))
        W(self.lcn_off(attrdef_lcn), attrdef_bytes().ljust(attrdef_cl * cs, b"\0"))
        W(self.lcn_off(upcase_lcn), struct.pack("<65536H", *upcase_table()))
        mbits = bytearray(mftbm_cl * cs)
        for recno in list(range(16)) + [r for r, rec in R.items() if rec[0x16] & 1]:
            mbits[recno // 8] |= 1 << (recno % 8)
        W(self.lcn_off(mftbm_lcn), mbits)
        for d in [self.root] + [n for n in self.user_nodes if n.is_dir]:
            self._write_index_blocks(d)
        for n in self.user_nodes:
            if not n.is_dir and not n.resident:
                self._write_data(n)
        cbits = bytearray(bitmap_cl * cs)
        for i, v in enumerate(self.bm):
            if v:
                cbits[i >> 3] |= 1 << (i & 7)
        W(self.lcn_off(bitmap_lcn), cbits)
        self.sysinfo = dict(mftbm=(mftbm_lcn, mftbm_cl), attrdef=(attrdef_lcn, attrdef_cl),
                            bitmap=(bitmap_lcn, bitmap_cl), upcase=(upcase_lcn, upcase_cl),
                            boot=(0, boot_cl), mirr=(self.mftmirr_lcn, mirr_cl), log=(self.logfile_lcn, log_cl))

    def _vcn_to_lcn(self, runs, vcn):
        v = 0
        for lcn, c in runs:
            if v <= vcn < v + c:
                return None if lcn is None else lcn + (vcn - v)
            v += c
        raise ValueError("vcn beyond runs")

    def _write_index_blocks(self, d: Node) -> None:
        if d.index["resident"]:
            return
        for blk in d.index["blocks"]:
            vcn = blk["b"] * self.cpb
            lcn = self._vcn_to_lcn(d.ia_runs, vcn)
            off = self.lcn_off(lcn)
            blk["offset"], blk["vcn"] = off, vcn
            self.disk.write(off, indx_block(vcn, blk["bytes"], blk["leaf"], self.next_lsn(), self.usn()))

    def _write_data(self, n: Node) -> None:
        cs = self.cs
        size = len(n.data)
        alloc = n.nclusters * cs
        stored = bytearray(n.stored) if n.stored is not None else bytearray(n.data) + bytes(alloc - size)
        if n.init_size is not None and n.garbage_tail:
            g = random.Random(f"garbage:{n.path()}")
            stored[n.init_size:alloc] = g.randbytes(alloc - n.init_size)
        vcn = 0
        for lcn, c in n.runs:
            if lcn is not None:
                self.disk.write(self.lcn_off(lcn), bytes(stored[vcn * cs:(vcn + c) * cs]))
            vcn += c

    # --- truth
    def allocated_byte_ranges(self):
        out, i, n = [], 0, self.nclusters
        bm = self.bm
        while i < n:
            if bm[i]:
                j = i
                while j < n and bm[j]:
                    j += 1
                out.append([self.lcn_off(i), self.lcn_off(j)])
                i = j
            else:
                i += 1
        bk = self.start + self.total_sectors * SECTOR
        out.append([bk, bk + SECTOR])
        return merge_ranges(out)

    def volume_truth(self) -> dict:
        return dict(
            role=self.role, name=self.name, label=self.label, start=self.start,
            partition_sectors=self.part_sectors, total_sectors=self.total_sectors,
            cluster_size=self.cs, record_size=RECORD_SIZE, index_record_size=INDEX_BLOCK,
            clusters=self.nclusters, serial=f"{self.serial:016X}",
            mft_lcn=self.mft_extents[0][0], mft_extents=[[l, c] for l, c in self.mft_extents],
            mft_extents_bytes=[[self.lcn_off(l), self.lcn_off(l + c)] for l, c in self.mft_extents],
            mft_records=self.mft_records, mftmirr_lcn=self.mftmirr_lcn,
            logfile=[self.logfile_lcn, self.logfile_size // self.cs],
            backup_boot_offset=self.start + self.total_sectors * SECTOR,
            format_time=ft_iso(self.fmt_time),
            system_files={k: list(v) for k, v in self.sysinfo.items()},
        )

    def data_ranges(self, n: Node):
        if n.is_dir or n.resident:
            return []
        cs, size, out, vcn = self.cs, len(n.data), [], 0
        if n.layout == "compressed":  # physical clusters holding the (compressed or raw) units
            return [[self.lcn_off(l), self.lcn_off(l + c)] for l, c in n.runs if l is not None]
        for lcn, c in n.runs:
            lo, hi = vcn * cs, min((vcn + c) * cs, size)
            if lcn is not None and hi > lo:
                out.append([self.lcn_off(lcn), self.lcn_off(lcn) + (hi - lo)])
            vcn += c
        return out

    def node_truth(self, n: Node) -> dict:
        si = n.times
        fnt = n.fn_times or (n.times[0],) * 4
        d = dict(path=n.path(), is_dir=n.is_dir, recno=n.recno, seq=n.seq,
                 parent_recno=n.parent.recno, parent_seq=n.parent.seq,
                 names=[dict(name=nm, ns=ns) for nm, ns, _ in n.fns],
                 si_ctime=ft_iso(si[0]), si_mtime=ft_iso(si[1]), si_mft_mtime=ft_iso(si[2]), si_atime=ft_iso(si[3]),
                 fn_ctime=ft_iso(fnt[0]), fn_mtime=ft_iso(fnt[1]), fn_mft_mtime=ft_iso(fnt[2]),
                 fn_atime=ft_iso(fnt[3]),
                 si_filetimes=list(si), si_attrs=n.si_attrs,
                 record_offset=self.record_offset(n.recno))
        if n.is_dir:
            idx = n.index
            d["layout"] = "resident" if idx["resident"] else ("contiguous" if len(n.ia_runs) == 1 else "fragmented")
            d["size"] = 0
            d["sha256"] = None
            d["indx_blocks"] = [dict(vcn=b["vcn"], offset=b["offset"], leaf=b["leaf"]) for b in idx["blocks"]]
            d["ia_runs"] = [[l, c] for l, c in n.ia_runs]
            d["children"] = len(n.children)
        else:
            size = len(n.data)
            d["size"] = size
            d["sha256"] = hashlib.sha256(n.data).hexdigest()
            if n.resident:
                d["layout"] = "resident"
            elif n.layout == "attrlist":
                d["layout"] = "attrlist"
            elif n.layout == "sparse":
                d["layout"] = "sparse"
            elif n.layout == "compressed":
                d["layout"] = "compressed"
                d["compression"] = dict(algorithm="LZNT1", unit_clusters=16, attr_flags=ATTRF_COMPRESSED,
                                        units=[k for k, _ in n.cu_plan],
                                        stored_clusters=sum(c for l, c in n.runs if l is not None))
            else:
                d["layout"] = "fragmented" if len(n.runs) > 1 else "contiguous"
            d["alloc_size"] = a8(size) if n.resident else n.nclusters * self.cs
            d["init_size"] = size if n.init_size is None else n.init_size
            runs, vcn = [], 0
            for lcn, c in n.runs:
                runs.append([vcn, lcn, c])
                vcn += c
            d["runs"] = runs
            d["data_ranges"] = self.data_ranges(n)
            if n.layout == "attrlist":
                d["ext_records"] = [dict(recno=n.ext_recno, seq=n.ext_seq, offset=self.record_offset(n.ext_recno),
                                         first_vcn=sum(c for _, c in n.runs[:n.split_at]))]
            if n.efs:
                d["encrypted"] = True
            if n.ads:
                d["streams"] = [dict(name=nm, size=len(v), sha256=hashlib.sha256(v).hexdigest(), resident=True)
                                for nm, v in n.ads]
        if n.note:
            d["builder_note"] = n.note
        return d


# --------------------------------------------------------------------------- content / names

DIR_NAMES = ["Belgeler", "Fotoğraflar", "Müzik", "Videolar", "İş Dosyaları", "Öğrenci Projeleri", "Muhasebe",
             "Şirket Evrakları", "Düğün Fotoğrafları", "Çocukların Ödevleri", "Yedekler", "Kişisel", "Faturalar",
             "Sözleşmeler", "Tez Çalışması", "Ürün Kataloğu", "Görüntüler", "Taslaklar", "Eski Belgeler",
             "Yazışmalar", "Sunumlar", "Raporlar", "Bordro", "Vergi Beyannameleri", "Kapadokya Gezisi",
             "Güneydoğu Turu", "Öğretmenler Günü", "Bayram Ziyareti", "Çalışmalar", "Doğum Günü"]
SUBDIR_NAMES = ["2010", "2011", "2012", "2013", "2014", "Ocak", "Şubat", "Mart", "Nisan", "Mayıs", "Haziran",
                "Temmuz", "Ağustos", "Eylül", "Ekim", "Kasım", "Aralık", "Eski", "Yeni Klasör", "Taranmış Belgeler",
                "Önemli", "Gönderilenler", "Gelen Evraklar", "Müşteriler", "Tedarikçiler", "Ödemeler", "Çekler",
                "Senetler", "Özel", "Diğer", "İzmir", "Ankara Şubesi", "Işıklar"]
FILE_STEMS = ["rapor", "bütçe planı", "özgeçmiş", "sınav sonuçları", "toplantı notları", "müşteri listesi",
              "fatura", "sözleşme taslağı", "teklif mektubu", "çalışma takvimi", "ödeme planı",
              "gelir gider tablosu", "proje sunumu", "ders notları", "şarkı sözleri", "tatil planı",
              "alışveriş listesi", "iş başvurusu", "dilekçe", "kira sözleşmesi", "sigorta poliçesi",
              "ürün fiyat listesi", "personel izinleri", "maaş bordrosu", "araç ruhsatı", "tapu fotokopisi",
              "nüfus cüzdanı", "diploma", "yüksek lisans tezi", "öğrenci listesi", "İstanbul Boğazı",
              "Kız Kulesi", "Ayasofya", "Göreme", "Pamukkale", "Ölüdeniz", "Uludağ", "Çeşme sahili",
              "Şile feneri", "Ağrı Dağı", "Iğdır gezisi", "ılık su faturası", "Şükrü Bey'e mektup"]
EXT_SPECS = {"docx": (8_000, 60_000), "xlsx": (6_000, 40_000), "pdf": (10_000, 300_000),
             "jpg": (20_000, 120_000), "txt": (80, 3_000), "pptx": (50_000, 400_000), "mp3": (300_000, 1_200_000),
             "png": (4_000, 80_000), "zip": (20_000, 400_000), "csv": (150, 6_000)}
EXT_WEIGHTS = [("docx", 14), ("xlsx", 10), ("pdf", 12), ("jpg", 20), ("txt", 12), ("pptx", 4), ("mp3", 2),
               ("png", 6), ("zip", 3), ("csv", 6)]
HEADERS = {
    "jpg": (b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x01\x00H\x00H\x00\x00", b"\xff\xd9"),
    "png": (b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR", b"\x00\x00\x00\x00IEND\xaeB`\x82"),
    "pdf": (b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n", b"\nstartxref\n0\n%%EOF\n"),
    "docx": (b"PK\x03\x04\x14\x00\x06\x00", b"PK\x05\x06" + bytes(18)),
    "xlsx": (b"PK\x03\x04\x14\x00\x06\x00", b"PK\x05\x06" + bytes(18)),
    "pptx": (b"PK\x03\x04\x14\x00\x06\x00", b"PK\x05\x06" + bytes(18)),
    "zip": (b"PK\x03\x04\x14\x00\x00\x00", b"PK\x05\x06" + bytes(18)),
    "mp3": (b"ID3\x03\x00\x00\x00\x00\x0f\x76", b""),
    "mp4": (b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom", b""),
    "vhd": (b"conectix\x00\x00\x00\x02\x00\x01\x00\x00", b""),
}
TEXT_WORDS = ("ve bir bu için çok daha olarak ile gibi değil şimdi önce sonra müşteri ödeme fatura toplantı "
              "rapor proje bütçe tarih saat lütfen teşekkürler İstanbul Ankara İzmir çalışma öğrenci öğretmen "
              "ışık güneş ağaç şehir ülke İğdır Çanakkale görüşmek üzere selamlar").split()
LONG_WORDS = ["Güçlü", "Çağdaş", "Işığında", "Öğretmenliği", "Düşünceleri", "Şükrü", "Gözlükçü", "Üçüncü",
              "Değerlendirmesi", "Çalışmaları", "Müdürlüğü", "Öğrencilerin", "Görüşülmüş", "İşçiliği",
              "Ağaçlandırılması", "Üniversitesi", "Şöleni", "Gülüşü", "Çiçekçi", "Söğütözü"]


def text_bytes(rng: random.Random, size: int) -> bytes:
    out = bytearray()
    while len(out) < size:
        line = " ".join(rng.choice(TEXT_WORDS) for _ in range(rng.randint(5, 14)))
        out += (line[0].upper() + line[1:] + ".\r\n").encode("utf-8")
    return bytes(out[:size])


def gen_content(rng: random.Random, ext: str, size: int) -> bytes:
    if size <= 0:
        return b""
    if ext in ("txt", "csv", "ini", "log", "m3u"):
        return text_bytes(rng, size)
    head, tail = HEADERS.get(ext, (b"", b""))
    if size < len(head) + len(tail):
        return (head + tail)[:size]
    return head + rng.randbytes(size - len(head) - len(tail)) + tail


def rand_size(rng, ext, scale=1.0):
    lo, hi = EXT_SPECS[ext]
    import math
    return int(math.exp(rng.uniform(math.log(lo), math.log(hi))) * scale)


def rand_times(rng, lo=None, hi=None):
    lo = lo or ft(2010, 1, 15)
    hi = hi or ft(2015, 6, 30)
    step = 10_000_000
    cr = rng.randrange(lo, hi - 400 * 86400 * step, step) if hi - lo > 500 * 86400 * step else rng.randrange(lo, hi, step)
    m = min(hi, cr + rng.randrange(0, 300 * 86400) * step)
    mft = min(hi, m + rng.randrange(0, 3 * 3600) * step)
    a = min(hi, max(m, mft) + rng.randrange(0, 90 * 86400) * step)
    return (cr, m, mft, a)


def long_name(rng: random.Random, ext: str) -> str:
    while True:
        words = []
        while True:
            words.append(rng.choice(LONG_WORDS))
            nm = " ".join(words) + "." + ext
            if len(nm.encode("utf-8")) > 300 or u16len(nm) > 230:
                break
        nm = " ".join(words[:-1]) + "." + ext
        if len(nm.encode("utf-8")) > 255 and u16len(nm) > 130 and u16len(nm) <= 255:
            return nm


class TreeGen:
    def __init__(self, rng: random.Random, root: Node, tlo=None, thi=None):
        self.rng, self.root = rng, root
        self.used = defaultdict(set)
        self.tlo, self.thi = tlo, thi
        self.all = []

    def uniq(self, parent: Node, name: str) -> str:
        base, dot, ext = name.rpartition(".")
        if not dot or not base:
            base, ext = name, ""
        cand, i = name, 2
        while cand.upper() in self.used[id(parent)]:
            cand = f"{base} ({i})" + (f".{ext}" if ext else "")
            i += 1
        self.used[id(parent)].add(cand.upper())
        return cand

    def dir(self, parent: Node, name: str, **kw) -> Node:
        n = Node(self.uniq(parent, name), is_dir=True, parent=parent, **kw)
        n.times = rand_times(self.rng, self.tlo, self.thi)
        self.all.append(n)
        return n

    def file(self, parent: Node, name: str, data: bytes, layout="auto", **kw) -> Node:
        n = Node(self.uniq(parent, name), parent=parent, data=data, layout=layout, **kw)
        n.ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
        n.times = rand_times(self.rng, self.tlo, self.thi)
        self.all.append(n)
        return n

    def rand_file(self, parent: Node, scale=1.0, ext=None) -> Node:
        rng = self.rng
        ext = ext or rng.choices([e for e, _ in EXT_WEIGHTS], [w for _, w in EXT_WEIGHTS])[0]
        r = rng.random()
        if ext == "jpg" and r < 0.5:
            name = rng.choice([f"IMG_{rng.randint(1, 9999):04d}.JPG", f"DSC{rng.randint(1, 99999):05d}.JPG",
                               f"P{rng.randint(1000000, 9999999)}.JPG"])
        elif ext == "txt" and r < 0.1:
            name = rng.choice(["OKUBENI.TXT", "NOTLAR.TXT", "LISTE.TXT", "README.TXT"])
        else:
            suffix = rng.choice(["", "", "", " 2012", " 2013", "_son", " - Kopya", "_v2", " yeni",
                                 " düzeltilmiş", f" {rng.randint(1, 99):02d}"])
            name = f"{rng.choice(FILE_STEMS)}{suffix}.{ext}"
        size = rand_size(rng, ext, scale)
        layout = "auto"
        f = self.file(parent, name, gen_content(random.Random(f"c:{rng.random()}"), ext, size), layout)
        if size > 64 * 1024 and rng.random() < 0.08:
            f.layout, f.pieces = "fragmented", rng.randint(2, 5)
        if rng.random() < 0.05:
            f.si_attrs |= FA_READONLY
        if rng.random() < 0.12 and f.ns_pref is None and not is_valid_83(f.name):
            f.ns_pref = NS_WIN32  # no short name generated
        return f

    def random_tree(self, n_entries, n_top, max_depth=4, dir_prob=0.13, scale=1.0, top_names=None):
        rng = self.rng
        tops = [self.dir(self.root, nm) for nm in (top_names or rng.sample(DIR_NAMES, n_top))]
        dirs = [(t, 1) for t in tops]
        count = len(tops)
        while count < n_entries:
            parent, depth = rng.choice(dirs)
            if depth < max_depth and rng.random() < dir_prob:
                d = self.dir(parent, rng.choice(SUBDIR_NAMES + DIR_NAMES))
                dirs.append((d, depth + 1))
            else:
                self.rand_file(parent, scale)
            count += 1
        return tops


def topo_order(rng: random.Random, root: Node):
    avail = list(root.children)
    out = []
    while avail:
        i = rng.randrange(len(avail))
        avail[i], avail[-1] = avail[-1], avail[i]
        n = avail.pop()
        out.append(n)
        avail.extend(n.children)
    return out


def dfs_order(root: Node):
    out = []

    def rec(d):
        for c in d.children:
            out.append(c)
            if c.is_dir:
                rec(c)
    rec(root)
    return out


def add_common_specials(g: TreeGen, rng: random.Random, tops, big_attrlist_size=600_000):
    """Long names, hidden files, attrlist file, empty file."""
    t0 = tops[0]
    g.file(t0, long_name(rng, "docx"), gen_content(rng, "docx", 23_456))
    ld = g.dir(tops[1 % len(tops)], long_name(rng, "d").rsplit(".", 1)[0])
    for _ in range(3):
        g.rand_file(ld)
    di = g.file(t0, "desktop.ini",
                b"[.ShellClassInfo]\r\nIconResource=C:\\Windows\\system32\\imageres.dll,-112\r\n")
    di.si_attrs = FA_HIDDEN | FA_SYSTEM | FA_ARCHIVE
    th = g.file(tops[-1], "Thumbs.db", gen_content(rng, "bin", 14_848))
    th.si_attrs = FA_HIDDEN | FA_SYSTEM | FA_ARCHIVE
    al = g.file(tops[-1], "düğün videosu (tam hali).mp4", gen_content(rng, "mp4", big_attrlist_size), "attrlist")
    al.pieces = 9
    g.file(t0, "Yeni Metin Belgesi.txt", b"")
    return al


# --------------------------------------------------------------------------- truth helpers

def _iter_index_entries(d: Node):
    idx = d.index
    if idx is None:
        return
    for e in idx["root_entries"]:
        yield ("rec", d), e
    for blk in idx["blocks"]:
        for e in blk["entries"]:
            yield ("blk", blk), e


def compute_expect(vol: Volume, ow: RangeSet, alloc: RangeSet | None = None) -> list:
    """Honest expectations for every old user node given the byte ranges written after the old FS."""
    def ok(off, ln):
        return ow.overlap(off, off + ln) == 0

    nodes = vol.user_nodes
    rec_ok = {n: ok(vol.record_offset(n.recno), RECORD_SIZE) for n in [vol.root] + nodes}
    ext_ok = {n: (ok(vol.record_offset(n.ext_recno), RECORD_SIZE) if n.ext_recno >= 0 else True) for n in nodes}
    loc = defaultdict(list)
    for d in [vol.root] + [n for n in nodes if n.is_dir]:
        for (kind, cont), e in _iter_index_entries(d):
            if e.child is None:
                continue
            surv = rec_ok[cont] if kind == "rec" else ok(cont["offset"], INDEX_BLOCK)
            loc[e.child].append((e.ns, surv, kind))
    memo = {}

    def resolve(p):
        """-> (ok, components, placeholders, broken_reason)"""
        if p is vol.root:
            return (True, [], [], None)
        if p in memo:
            return memo[p]
        if rec_ok[p]:
            r = resolve(p.parent)
            res = (r[0], r[1] + [p.name], r[2], r[3])
        else:
            longs = [k for ns, s, k in loc[p] if s and ns != NS_DOS]
            doss = [k for ns, s, k in loc[p] if s and ns == NS_DOS]
            if longs:
                nm = p.name
            elif doss:
                nm = p.dos_name
            else:
                nm = None
            if nm is None:
                res = (False, [], [], f"dir '{p.path()}' (rec {p.recno}) lost and no surviving index entry names it")
            else:
                r = resolve(p.parent)
                via = "INDX" if (longs or doss)[0] == "blk" else "parent $INDEX_ROOT"
                res = (r[0], r[1] + [nm], r[2] + [f"{'/'.join(r[1] + [nm])} (rec {p.recno}, named via {via})"], r[3])
        memo[p] = res
        return res

    surv_memo = {}

    def has_surv(d):
        if d not in surv_memo:
            surv_memo[d] = any(rec_ok[c] or (c.is_dir and has_surv(c)) for c in d.children)
        return surv_memo[d]

    out = []
    for n in nodes:
        t = vol.node_truth(n)
        t["record_survives"] = rec_ok[n]
        notes = []
        if not rec_ok[n]:
            t["path_reconstructable"] = False
            t["data_status"] = "unknown"
            if n.is_dir:
                r = resolve(n)
                if r[0] and has_surv(n):
                    t["expect"] = "recovered"
                    t["placeholder"] = True
                    t["times_recoverable"] = False
                    t["path_reconstructable"] = True
                    alt = "/".join(r[1])
                    if alt != n.path():
                        t["path_alt"] = alt
                    notes.append(f"MFT record {n.recno} overwritten; directory re-creatable as placeholder named from "
                                 f"surviving index entry (SI times lost, FN times in INDX key); path: {r[2][-1]}")
                else:
                    t["expect"] = "record_lost"
                    why = r[3] if not r[0] else "no surviving descendants"
                    notes.append(f"MFT record {n.recno} overwritten by new-volume writes; {why}")
            else:
                t["expect"] = "record_lost"
                notes.append(f"MFT record {n.recno} overwritten by new-volume writes")
            t["note"] = "; ".join(notes)
            out.append(t)
            continue
        pr = resolve(n.parent)
        t["path_reconstructable"] = pr[0]
        if pr[0]:
            alt = "/".join(pr[1] + [n.name])
            if alt != n.path():
                t["path_alt"] = alt
            if pr[2]:
                notes.append("path via placeholder dir(s): " + ", ".join(pr[2]))
        else:
            notes.append("parent chain broken: " + pr[3])
        status = "ok"
        if not n.is_dir:
            rngs = t.get("data_ranges", [])
            tot = sum(b - a for a, b in rngs)
            hit = sum(ow.overlap(a, b) for a, b in rngs)
            t["overwritten_bytes"] = hit
            if tot and hit == tot:
                status = "overwritten"
            elif hit:
                status = "partial"
            if hit:
                notes.append(f"{hit}/{tot} data bytes overwritten by new-volume writes")
                if alloc is not None:
                    ahit = sum(alloc.overlap(a, b) for a, b in rngs)
                    t["overwritten_bytes_in_new_allocated"] = ahit
                    if ahit == 0:
                        status = "undetectable_damage"
                        t["damage"] = "overwritten" if hit == tot else "partial"
                        notes.append("all damaged bytes lie in clusters that are FREE in the new $Bitmap "
                                     "(written by new files that were later deleted): a bitmap-based tool "
                                     "will report OK although the content is wrong")
            if not ext_ok[n]:
                status = "partial" if status == "ok" else status
                notes.append(f"extension record {n.ext_recno} lost: runs from VCN "
                             f"{t['ext_records'][0]['first_vcn']} unknown")
        t["data_status"] = status
        if status == "ok" and n.efs:
            t["expect"] = "encrypted_raw"
            notes.append("EFS: $DATA flag 0x4000; expected output is the raw stored (encrypted) bytes")
        elif status == "ok":
            t["expect"] = "recovered" if pr[0] else "recovered_orphan"
            if not notes:
                notes.append("record and data intact")
        else:
            t["expect"] = status
        t["note"] = "; ".join(notes)
        out.append(t)
    return out


def finish_truth(scenario, seed, disk, volumes, old_vols, ow_ranges, new_vols, partitions, extra_notes,
                 extra=None):
    ow = RangeSet(ow_ranges)
    alloc = []
    for v in new_vols:
        alloc += v.allocated_byte_ranges()
    alloc_rs = RangeSet(alloc) if new_vols else None
    files = []
    for v in old_vols:
        for t in compute_expect(v, ow, alloc_rs):
            if len(old_vols) > 1:
                t["volume"] = v.name
            files.append(t)
    vt = []
    for v in volumes:
        d = v.volume_truth()
        if v.role == "old":
            d["primary_boot_survives"] = ow.overlap(v.start, v.start + SECTOR) == 0
            d["backup_boot_survives"] = ow.overlap(d["backup_boot_offset"], d["backup_boot_offset"] + SECTOR) == 0
            d["record0_survives"] = ow.overlap(v.record_offset(0), v.record_offset(0) + RECORD_SIZE) == 0
        vt.append(d)
    truth = dict(
        scenario=scenario, seed=seed, image_size=disk.size, builder="tools/tests/build_synthetic.py",
        partitions=[dict(index=i, boot=b, type=t, start_lba=s, sectors=c, start=s * SECTOR)
                    for i, (b, t, s, c) in enumerate(partitions)],
        volumes=vt,
        new_volume_allocated_ranges=merge_ranges(alloc),
        overwritten_ranges=merge_ranges(ow_ranges),
        expect_counts=dict(Counter(f["expect"] for f in files)),
        expect_counts_files=dict(Counter(f["expect"] for f in files if not f["is_dir"])),
        legend={
            "expect": "recovered | recovered_orphan | record_lost | overwritten | partial | undetectable_damage | "
                      "encrypted_raw (see module docstring)",
            "si_ctime": "$STANDARD_INFORMATION creation time; si_mft_mtime = MFT entry modification time",
            "ns": "0 POSIX, 1 Win32, 2 DOS, 3 Win32&DOS",
            "runs": "[vcn, lcn|null(sparse), clusters]",
            "data_ranges": "absolute image byte ranges [start,end) holding bytes [0,size) of the unnamed $DATA",
            "overwritten_ranges": "every byte range written after the old file system was complete",
            "new_volume_allocated_ranges": "clusters set in the new volume(s) $Bitmap + backup boot sector",
        },
        notes=extra_notes,
        **(extra or {}),
        files=files,
    )
    return truth


# --------------------------------------------------------------------------- scenarios

def _sc_plain(seed):
    rng = random.Random(f"plain:{seed}")
    size = 48 * MiB
    disk = Disk(size)
    lba = 2048
    psec = size // SECTOR - lba
    parts = [(True, 0x07, lba, psec)]
    disk.write(0, mbr_sector(parts, 0x5A1D0C3E))
    cs = 4096
    ncl = (psec - 1) * SECTOR // cs
    vol = Volume(disk, start=lba * SECTOR, part_sectors=psec, cluster_size=cs, serial=0x3C5E91A27B4D1F08,
                 label="Yedek Disk", fmt_time=ft(2010, 3, 2, 9, 15, 4), seed_tag=f"plainvol:{seed}",
                 mft_extents=[(3072, 64)], mftmirr_lcn=ncl // 2, logfile_lcn=16, logfile_size=1 * MiB,
                 meta_hint=280, data_hint=400, role="old", name="old")
    g = TreeGen(rng, vol.root)
    tops = g.random_tree(60, 6, max_depth=4)
    add_common_specials(g, rng, tops, 700_000)
    kg = g.dir(tops[1], "Kapadokya Gezisi")
    for i in range(48):
        g.file(kg, f"IMG_{1200 + i:04d}.JPG", gen_content(rng, "jpg", rng.randint(9_000, 30_000)))
    fr = g.file(tops[2], "proje arşivi.zip", gen_content(rng, "zip", 410_000), "fragmented")
    fr.pieces = 5
    g.file(vol.root, "okubeni.txt", text_bytes(rng, 320))
    g.file(vol.root, "kurulum notları.pdf", gen_content(rng, "pdf", 58_000))
    vol.set_users(topo_order(rng, vol.root))
    vol.build()
    return disk, finish_truth("plain", seed, disk, [vol], [vol], [], [], parts,
                        ["single intact NTFS volume at 1 MiB in an MBR partition (type 0x07); 4 KiB clusters"])


def _quickformat_new(disk, start, psec, cs, seed, log_lcn, meta_lcn, dry):
    disk.dry = dry
    v = Volume(disk, start=start, part_sectors=psec, cluster_size=cs, serial=0x9E44A0D17C2B3366,
               label="Yeni Birim", fmt_time=ft(2015, 9, 14, 16, 2, 41), seed_tag=f"qfnew:{seed}",
               mft_extents=[(4096, 64)], mftmirr_lcn=2, logfile_lcn=log_lcn, logfile_size=2 * MiB,
               meta_hint=meta_lcn, data_hint=meta_lcn + 64, role="new", name="new")
    v.build()
    disk.dry = False
    return v


def _sc_quickformat(seed):
    rng = random.Random(f"qf:{seed}")
    size = 96 * MiB
    disk = Disk(size)
    lba = 2048
    psec = size // SECTOR - lba
    parts = [(True, 0x07, lba, psec)]
    disk.write(0, mbr_sector(parts, 0x1B2C3D4E))
    cs, start = 4096, lba * SECTOR
    old = Volume(disk, start=start, part_sectors=psec, cluster_size=cs, serial=0x52F0C3D9A1B2E477,
                 label="Arşiv", fmt_time=ft(2010, 1, 9, 13, 40, 12), seed_tag=f"qfold:{seed}",
                 mft_extents=[(4096, 128), (12288, 128)], mftmirr_lcn=2, logfile_lcn=64, logfile_size=2 * MiB,
                 meta_hint=3, data_hint=600, role="old", name="old")
    g = TreeGen(rng, old.root)
    tops = g.random_tree(270, 8, max_depth=4, dir_prob=0.16, scale=0.7)
    add_common_specials(g, rng, tops, 500_000)
    foto = next((t for t in tops if t.name == "Fotoğraflar"), None) or g.dir(old.root, "Fotoğraflar")
    for i in range(24):  # enough siblings that Fotoğraflar gets a non-resident ($INDEX_ALLOCATION) index
        g.file(foto, f"Bayram {2011 + i % 4} - {i + 1:02d}.jpg", gen_content(rng, "jpg", rng.randint(15_000, 50_000)))
    big = g.dir(foto, "2013 Yaz Tatili")
    for i in range(300):
        if i % 4 == 3:
            nm = f"tatil {i:03d} - Çeşme.jpg"
        else:
            nm = f"IMG_{4000 + i:04d}.JPG"
        g.file(big, nm, gen_content(rng, "jpg", rng.randint(15_000, 70_000)))
    al2 = g.file(tops[3], "muhasebe yedeği 2014.zip", gen_content(rng, "zip", 300_000), "attrlist")
    al2.pieces = 8
    order = topo_order(rng, old.root)
    old.set_users(order)
    old.build()

    # Choose where the new $LogFile (2 MiB) and the small new metadata (~36 clusters) land.  Both are
    # searched deterministically: the $LogFile over INDX blocks of lost directories (so some subtrees
    # become orphans), the metadata over data of files whose records survive (overwritten / partial).
    def bad(lo, hi):
        return lo < 600 or hi > old.nclusters - 10 or not (hi <= 4096 or lo >= 4096 + 128) or \
            not (hi <= 12288 or lo >= 12288 + 128)

    def trial(L, M):
        disk.log = []
        _quickformat_new(disk, start, psec, cs, seed, L, M, dry=True)
        ow = disk.log + [(0, SECTOR)]
        disk.log = None
        return Counter(t["expect"] for t in compute_expect(old, RangeSet(ow)))

    lost_dirs = [n for n in old.user_nodes if n.is_dir and n.recno < 256 and not n.index["resident"]]
    cands = sorted({(blk["offset"] - start) // cs - k for d in lost_dirs for blk in d.index["blocks"]
                    for k in (40, 300)})
    park = 7000  # metadata parking spot while choosing L
    best = None
    for L in cands:
        if bad(L, L + 512):
            continue
        orph = trial(L, park)["recovered_orphan"]
        score = (5 <= orph <= 60) * 1000 - abs(orph - 25)
        if best is None or score > best[0]:
            best = (score, L)
    log_lcn = best[1]
    survivors = sorted((r[0] - start) // cs for n in old.user_nodes if n.recno >= 256 and not n.is_dir
                       for r in old.data_ranges(n)[:1])
    best = None
    for M in survivors[::7]:
        M -= 3
        if bad(M, M + 40) or not (M + 40 <= log_lcn or M >= log_lcn + 512):
            continue
        c = trial(log_lcn, M)
        score = (c["overwritten"] >= 2) * 10 + (c["partial"] >= 1) * 10 - abs(c["overwritten"] - 3)
        if best is None or score > best[0]:
            best = (score, M)
    meta_lcn = best[1]
    disk.log = []
    new = _quickformat_new(disk, start, psec, cs, seed, log_lcn, meta_lcn, dry=False)
    ow = disk.log
    disk.log = None
    notes = [
        "old volume: Windows-XP-era layout ($LogFile at LCN 64), $MFT fragmented: 2 extents (LCN 4096 x128, "
        "LCN 12288 x128), user records from 64",
        f"Windows 7 style quick format of the same partition: same geometry, new serial, new 256 KiB $MFT at "
        f"LCN 4096 (old records 0-255 replaced), $MFTMirr LCN 2, new 2 MiB $LogFile at LCN {log_lcn} "
        f"(0xFF fill, over INDX blocks of lost dirs), new $MFT bitmap/$AttrDef/$Bitmap/$UpCase/root INDX "
        f"from LCN {meta_lcn} (over data of files whose records survive)",
        "old records >= 256 survive; old root INDX block (LCN ~38) survives so top-level dirs can be named",
    ]
    return disk, finish_truth("quickformat_same_offset", seed, disk, [old, new], [old], ow, [new], parts, notes)


def _sc_repartitioned(seed):
    rng = random.Random(f"rp:{seed}")
    size = 64 * MiB
    disk = Disk(size)
    total = size // SECTOR
    cyl = 255 * 63
    old_lba = 63
    old_end = (total // cyl) * cyl  # exclusive, cylinder aligned (XP style)
    old_psec = old_end - old_lba
    old_parts = [(True, 0x07, old_lba, old_psec)]
    disk.write(0, mbr_sector(old_parts, 0x0BADF00D))
    cs = 4096
    old_start = old_lba * SECTOR
    old_ncl = (old_psec - 1) * SECTOR // cs
    mirr = old_ncl // 2
    old_mft_lcn = 5440
    old = Volume(disk, start=old_start, part_sectors=old_psec, cluster_size=cs, serial=0x1F2E3D4C5B6A7988,
                 label="Yerel Disk", fmt_time=ft(2010, 2, 20, 11, 5, 0), seed_tag=f"rpold:{seed}",
                 mft_extents=[(old_mft_lcn, 128)], mftmirr_lcn=mirr, logfile_lcn=mirr + 8,
                 logfile_size=2 * MiB, meta_hint=mirr + 8 + 512, data_hint=300, role="old", name="old")
    g = TreeGen(rng, old.root, ft(2010, 3, 1), ft(2013, 12, 31))
    tops = g.random_tree(205, 7, max_depth=4, dir_prob=0.12, scale=0.7)
    add_common_specials(g, rng, tops, 450_000)
    old.set_users(topo_order(rng, old.root))
    old.build()

    disk.log = []
    p1_lba, p1_sec = 2048, 16384
    p2_lba = p1_lba + p1_sec
    p2_sec = total - p2_lba
    parts = [(True, 0x07, p1_lba, p1_sec), (False, 0x07, p2_lba, p2_sec)]
    disk.write(0, mbr_sector(parts, 0x7E11A5C3))
    disk.write(SECTOR, bytes((2048 - 1) * SECTOR))  # gap wiped (old primary boot sector at 63 lost)
    p1 = Volume(disk, start=p1_lba * SECTOR, part_sectors=p1_sec, cluster_size=cs, serial=0x44D2A1B9E0F17C55,
                label="Sistem için Ayrılmış", fmt_time=ft(2015, 4, 11, 10, 31, 7), seed_tag=f"rpp1:{seed}",
                mft_extents=[(682, 64)], mftmirr_lcn=2, logfile_lcn=746, logfile_size=1 * MiB,
                meta_hint=1002, data_hint=1100, role="new", name="new_p1")
    p1.build()
    p2_start = p2_lba * SECTOR
    target = old.record_offset(0) + 232 * RECORD_SIZE + 512  # second half of old record 232 onwards
    l2 = cdiv(target - p2_start, cs)
    p2 = Volume(disk, start=p2_start, part_sectors=p2_sec, cluster_size=cs, serial=0x8A61F3C2D4B5E097,
                label="", fmt_time=ft(2015, 4, 11, 10, 31, 52), seed_tag=f"rpp2:{seed}",
                mft_extents=[(4693, 64)], mftmirr_lcn=2, logfile_lcn=l2, logfile_size=2 * MiB,
                meta_hint=l2 + 512, data_hint=l2 + 600, role="new", name="new_p2")
    p2.build()
    ow = disk.log
    disk.log = None
    notes = [
        "old XP-style volume at sector 63 (not 4K aligned), 4 KiB clusters, cylinder-aligned end; "
        "$MFTMirr at the volume middle; old user data starts at old LCN 300 (outside the wiped gap)",
        "new MBR: 'System Reserved' 8 MiB at 1 MiB + data partition at 9 MiB; both quick-formatted "
        "(4 KiB clusters); sectors 1..2047 zeroed so the old primary boot sector is gone, old backup boot "
        "sector at the end of the old partition survives",
        f"new_p2 $LogFile at its LCN {l2} overwrites the old $MFT from the 2nd sector of old record 232 on; "
        "old records 0..231 survive",
    ]
    return disk, finish_truth("repartitioned_shift", seed, disk, [old, p1, p2], [old], ow, [p1, p2], parts, notes)


def _sc_fragmented(seed):
    rng = random.Random(f"fs:{seed}")
    size = 32 * MiB
    disk = Disk(size)
    lba = 2048
    psec = size // SECTOR - lba
    parts = [(True, 0x07, lba, psec)]
    disk.write(0, mbr_sector(parts, 0x600DCAFE))
    cs = 512
    ncl = (psec - 1) * SECTOR // cs
    vol = Volume(disk, start=lba * SECTOR, part_sectors=psec, cluster_size=cs, serial=0x0123456789ABCDEF,
                 label="Parçalı", fmt_time=ft(2011, 6, 1, 8, 0, 0), seed_tag=f"fsvol:{seed}",
                 mft_extents=[(16384, 144), (28000, 96), (9000, 128)], mftmirr_lcn=ncl // 2,
                 logfile_lcn=64, logfile_size=1 * MiB, meta_hint=2112, data_hint=3000, role="old", name="old")
    g = TreeGen(rng, vol.root)
    R = vol.root
    bel = g.dir(R, "Belgeler")
    g.file(bel, "özgeçmiş.pdf", gen_content(rng, "pdf", 45_000))
    ads = g.file(bel, "indirilen_belge.pdf", gen_content(rng, "pdf", 30_123))
    ads.ads = [("Zone.Identifier", b"[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=http://www.example.com.tr/\r\n"
                                   b"HostUrl=http://www.example.com.tr/belge.pdf\r\n")]
    ads.note = "has alternate data stream Zone.Identifier"
    e = g.file(bel, "boş dosya.txt", b"")
    e.note = "empty file (resident $DATA, length 0)"
    r1 = g.file(bel, "not.txt", text_bytes(rng, 200), "resident")
    r1.note = "resident $DATA"
    ki = g.file(bel, "kısa.ini", b"[Ayarlar]\r\nDil=tr-TR\r\nTema=koyu\r\n", "resident")
    ki.si_attrs = FA_HIDDEN | FA_ARCHIVE
    iz = g.file(bel, "yarım_yazılmış.log", text_bytes(rng, 100_000) + bytes(200_000), "contiguous")
    iz.init_size = 100_000
    iz.garbage_tail = True
    iz.note = "initialized size 100000 < real size 300000; on-disk bytes past init are garbage"
    par = g.dir(R, "Parçalı")
    frag_runs = [(20000, 37), (20200, 20), (20100, 50), (20328, 16), (20060, 30), (24000, 300), (20160, 25),
                 (20090, 9)]
    tot = sum(c for _, c in frag_runs)
    f1 = g.file(par, "çok_parçalı_video.mp4", gen_content(rng, "mp4", tot * cs - 123), "explicit")
    f1.explicit_runs = frag_runs
    f1.note = "8 runs out of disk order; LCN deltas +200,-100,+228,-268,+3940,-3840,-70 (multi-byte signed)"
    f2 = g.file(par, "küçük parçalı.bin", gen_content(rng, "bin", 3000), "explicit")
    f2.explicit_runs = [(21000, 3), (20872, 3)]
    f2.note = "LCN delta exactly -128 (1-byte 0x80)"
    f3 = g.file(par, "uzak_başlangıç.dat", gen_content(rng, "bin", 10_000), "explicit")
    f3.explicit_runs = [(40000, 20)]
    f3.note = "first LCN 40000 needs a 3-byte offset field (0x409C00)"
    f4 = g.file(par, "parçalı_büyük_arşiv.zip", gen_content(rng, "zip", 200_000), "attrlist")
    f4.pieces = 14
    f4.note = "$ATTRIBUTE_LIST: $DATA split between base record and extension record"
    sp = g.dir(R, "Seyrek")
    pat = [(True, 128), (False, 16384), (True, 64), (False, 8192)]
    tcl = sum(c for _, c in pat)
    sz = tcl * cs - 300
    data = bytearray(sz)
    hd = HEADERS["vhd"][0]
    data[0:128 * cs] = hd + rng.randbytes(128 * cs - len(hd))
    o = (128 + 16384) * cs
    data[o:o + 64 * cs] = rng.randbytes(64 * cs)
    s1 = g.file(sp, "sanal_disk.vhd", bytes(data), "sparse")
    s1.sparse_pattern = pat
    s1.si_attrs |= FA_SPARSE
    s1.note = "sparse: data, 8 MiB hole, data, 4 MiB trailing hole"
    pat2 = [(False, 2000), (True, 16)]
    d2 = bytes(2000 * cs) + gen_content(rng, "bin", 16 * cs)
    s2 = g.file(sp, "seyrek_başlangıç.dat", d2, "sparse")
    s2.sparse_pattern = pat2
    s2.si_attrs |= FA_SPARSE
    s2.note = "sparse file starting with a hole"
    bk = g.dir(R, "Büyük Küçük Harf")
    p1 = g.file(bk, "Notlar.txt", text_bytes(rng, 150), "resident", ns_pref=NS_POSIX)
    g.used[id(bk)].discard("NOTLAR.TXT")
    p2 = g.file(bk, "notlar.txt", text_bytes(rng, 170), "resident", ns_pref=NS_POSIX)
    p1.note = p2.note = "POSIX namespace, names differ only in case"
    foto = g.dir(R, "Fotoğraf Arşivi")
    for i in range(70):
        nm = f"IMG_{i + 1:04d}.JPG" if i % 3 else f"Göreme balon turu {i:02d}.jpg"
        fx = g.file(foto, nm, gen_content(rng, "jpg", rng.randint(2_000, 6_000)))
        if i in (10, 40):
            fx.layout, fx.pieces = "fragmented", 3
    ar = g.dir(R, "Arşiv")
    y = g.dir(ar, "2014")
    ek = g.dir(y, "Ekim")
    g.file(ek, long_name(rng, "pdf"), gen_content(rng, "pdf", 12_345))
    ld = g.dir(ar, long_name(rng, "x").rsplit(".", 1)[0])
    g.file(ld, "rapor.docx", gen_content(rng, "docx", 20_000))
    g.file(R, "README.TXT", text_bytes(rng, 400))
    vol.set_users(dfs_order(R))
    vol.build()
    return disk, finish_truth("fragmented_and_sparse", seed, disk, [vol], [vol], [], [], parts, [
        "512-byte clusters: clusters-per-MFT-record = 0x02, clusters-per-index-record = 0x08, "
        "INDX VCNs counted in clusters (block n has VCN 8n)",
        "$MFT fragmented into 3 extents (LCN 16384 x144, 28000 x96, 9000 x128) - the last delta is negative",
    ])


WIN_DLL_STEMS = ["kernel32", "ntdll", "user32", "gdi32", "advapi32", "shell32", "ole32", "oleaut32", "comctl32",
                 "comdlg32", "ws2_32", "wininet", "urlmon", "crypt32", "rpcrt4", "secur32", "setupapi", "shlwapi",
                 "msvcrt", "winmm", "version", "imm32", "dwmapi", "uxtheme", "propsys", "wintrust", "netapi32",
                 "dnsapi", "iphlpapi", "mswsock", "winhttp", "bcrypt", "ncrypt", "d3d9", "d3d11", "dxgi", "mfplat",
                 "msctf", "powrprof", "sspicli", "cfgmgr32", "devobj", "wevtapi", "taskschd", "wbemcomn",
                 "msi", "mshtml", "jscript", "vbscript", "explorerframe"]
WIN_EXE = ["svchost.exe", "explorer.exe", "lsass.exe", "services.exe", "winlogon.exe", "csrss.exe", "smss.exe",
           "taskmgr.exe", "notepad.exe", "cmd.exe", "regedit.exe", "mmc.exe", "rundll32.exe", "dllhost.exe",
           "conhost.exe", "spoolsv.exe", "wininit.exe", "dwm.exe", "msiexec.exe", "SearchIndexer.exe"]


def _win_tree(g: TreeGen, rng: random.Random, root: Node):
    """New-generation Windows install tree. Returns (front, deleted) node lists for the creation order."""
    def mz(sz):
        return b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00" + rng.randbytes(max(0, sz - 16))
    win = g.dir(root, "Windows")
    temp = g.dir(win, "Temp")
    deleted = []
    for i in range(12):  # setup scratch files, created first and deleted later
        sz = rng.randint(40_000, 220_000)
        f = g.file(temp, f"~DF{rng.randrange(16 ** 4):04X}{i:02d}.tmp", rng.randbytes(sz))
        f.deleted = True
        deleted.append(f)
    s32 = g.dir(win, "System32")
    used = set()
    for i in range(330):
        stem = rng.choice(WIN_DLL_STEMS)
        nm = stem + ".dll" if stem not in used else f"{stem}{rng.choice(['ex', 'ui', 'core', 'svc', '2', 'ext'])}.dll"
        used.add(stem)
        g.file(s32, nm, mz(int(rand_size(rng, "docx") * 1.5)))
    for nm in WIN_EXE:
        g.file(s32, nm, mz(rng.randint(20_000, 300_000)))
    drv = g.dir(s32, "drivers")
    for nm in ["ntfs.sys", "tcpip.sys", "ndis.sys", "disk.sys", "volmgr.sys", "partmgr.sys", "fltMgr.sys", "acpi.sys"]:
        g.file(drv, nm, mz(rng.randint(40_000, 900_000)))
    wow = g.dir(win, "SysWOW64")
    for i in range(110):
        g.file(wow, f"{rng.choice(WIN_DLL_STEMS)}{i:03d}.dll", mz(int(rand_size(rng, "docx"))))
    fonts = g.dir(win, "Fonts")
    for nm in ["arial.ttf", "arialbd.ttf", "times.ttf", "cour.ttf", "tahoma.ttf", "verdana.ttf", "calibri.ttf",
               "cambria.ttc", "segoeui.ttf", "consola.ttf", "georgia.ttf", "trebuc.ttf"]:
        g.file(fonts, nm, b"\x00\x01\x00\x00\x00\x10\x01\x00" + rng.randbytes(rng.randint(60_000, 400_000)))
    inf = g.dir(win, "inf")
    for i in range(50):
        g.file(inf, f"oem{i}.inf", text_bytes(rng, rng.randint(200, 9000)))
    g.file(temp, "setupact.log", text_bytes(rng, 48_000))
    pf = g.dir(root, "Program Files")
    for sub, k in [("Windows Defender", 10), ("Internet Explorer", 14), ("Windows Mail", 6)]:
        d = g.dir(pf, sub)
        for i in range(k):
            g.file(d, f"{sub.split()[-1].lower()}{i:02d}.dll", mz(rng.randint(10_000, 250_000)))
    users = g.dir(root, "Users")
    ayse = g.dir(users, "Ayşe")
    for sub in ["Masaüstü", "Belgeler", "İndirilenler", "Resimler"]:
        d = g.dir(ayse, sub)
        for _ in range(4):
            g.rand_file(d, 0.5)
    app = g.dir(g.dir(ayse, "AppData"), "Local")
    lt = g.dir(app, "Temp")
    for i in range(6):
        g.file(lt, f"wct{rng.randrange(16 ** 4):04X}.tmp", rng.randbytes(rng.randint(500, 30_000)))
    pub = g.dir(users, "Public")
    g.file(pub, "desktop.ini", b"[.ShellClassInfo]\r\nLocalizedResourceName=@%SystemRoot%\\system32\\shell32.dll,-21816\r\n")
    g.dir(root, "$Recycle.Bin")
    g.file(root, "bootmgr", mz(383_786)).si_attrs = FA_HIDDEN | FA_SYSTEM | FA_ARCHIVE | FA_READONLY
    g.file(root, "BOOTSECT.BAK", rng.randbytes(8192)).si_attrs = FA_HIDDEN | FA_SYSTEM | FA_ARCHIVE | FA_READONLY
    return [win, temp] + deleted, deleted


def _sc_windows_installed(seed):
    rng = random.Random(f"wi:{seed}")
    size = 104 * MiB
    disk = Disk(size)
    lba = 2048
    psec = size // SECTOR - lba
    parts = [(True, 0x07, lba, psec)]
    disk.write(0, mbr_sector(parts, 0x2E6F1A90))
    cs, start = 4096, lba * SECTOR
    old = Volume(disk, start=start, part_sectors=psec, cluster_size=cs, serial=0x7A31C0FFEE21D4B2,
                 label="Veri", fmt_time=ft(2010, 2, 1, 10, 0, 0), seed_tag=f"wiold:{seed}",
                 mft_extents=[(4096, 256), (21000, 128), (9000, 128)], mftmirr_lcn=2, logfile_lcn=64,
                 logfile_size=2 * MiB, meta_hint=3, data_hint=600, role="old", name="old")
    g = TreeGen(rng, old.root)
    tops = g.random_tree(1290, 10, max_depth=5, dir_prob=0.14, scale=0.35)
    add_common_specials(g, rng, tops, 500_000)
    foto = next((t for t in tops if t.name == "Fotoğraflar"), None) or g.dir(old.root, "Fotoğraflar")
    for i in range(24):
        g.file(foto, f"Bayram {2011 + i % 4} - {i + 1:02d}.jpg", gen_content(rng, "jpg", rng.randint(15_000, 50_000)))
    big = g.dir(foto, "2014 Karadeniz Turu")
    for i in range(160):
        nm = f"IMG_{7000 + i:04d}.JPG" if i % 5 else f"Uzungöl {i:03d}.jpg"
        g.file(big, nm, gen_content(rng, "jpg", rng.randint(12_000, 45_000)))
    old.set_users(topo_order(rng, old.root))
    old.build()
    old_end = max(i for i, v in enumerate(old.bm) if v and i < 21000)

    # new volume = quick format + Windows setup, expressed as its final state
    new_recs = 768  # new $MFT grew contiguously from LCN 4096 to 192 clusters
    seq_over = {n.recno: n.seq for n in old.user_nodes if n.is_dir and 64 <= n.recno < new_recs}
    data_hint = old_end - 1500
    new = Volume(disk, start=start, part_sectors=psec, cluster_size=cs, serial=0xC4F2093B1E77A605,
                 label="", fmt_time=ft(2015, 10, 3, 14, 12, 9), seed_tag=f"winew:{seed}",
                 mft_extents=[(4096, new_recs * RECORD_SIZE // cs)], mftmirr_lcn=2, logfile_lcn=1500,
                 logfile_size=2 * MiB, meta_hint=2012, data_hint=data_hint, role="new", name="new")
    ng = TreeGen(random.Random(f"wit:{seed}"), new.root, ft(2015, 10, 3, 14, 13), ft(2015, 12, 20))
    front, deleted = _win_tree(ng, ng.rng, new.root)
    page = ng.file(new.root, "pagefile.sys", b"", "explicit")
    page_cl = 4096
    page.explicit_runs = [(old_end - 900, page_cl)]
    page.data = random.Random(f"page:{seed}").randbytes(page_cl * cs)
    page.si_attrs = FA_HIDDEN | FA_SYSTEM | FA_ARCHIVE
    fs = set(map(id, front)) | {id(page)}
    order = front + [page] + [n for n in topo_order(ng.rng, new.root) if id(n) not in fs]
    new.set_users(order, seq_override=seq_over)
    disk.log = []
    new.build()
    ow = disk.log
    disk.log = None

    # new-generation index entries whose (recno, seq) equal an old directory's reference
    colls = []
    old_by_rec = {n.recno: n for n in old.user_nodes}
    for d in [new.root] + [n for n in new.user_nodes if n.is_dir]:
        for (kind, cont), e in _iter_index_entries(d):
            if e.child is None or e.ns == NS_DOS:
                continue
            o = old_by_rec.get(e.child.recno)
            if o is not None and o.is_dir and o.seq == e.child.seq:
                colls.append(dict(recno=o.recno, seq=o.seq, old_path=o.path(), new_path=e.child.path(),
                                  new_entry_in=("INDX@%d" % cont["offset"]) if kind == "blk" else "new $INDEX_ROOT"))
    notes = [
        "old volume: 4 KiB clusters, ~1500 user records, $MFT in 3 extents (LCN 4096 x256, 21000 x128, 9000 x128)",
        f"quick format + Windows setup on the same partition: new $MFT grew contiguously to {new_recs} records at "
        f"LCN 4096 (old records 0..{new_recs - 1} replaced in place by new-generation records), new $LogFile at "
        "LCN 1500, Windows/Program Files/Users tree, pagefile.sys (16 MiB contiguous); new file data also lands "
        "on the old $MFT fragment at LCN 9000 (old records from 1536 on)",
        f"{len(deleted)} new files under Windows/Temp were created then deleted: records kept with in-use flag clear, "
        "clusters free in the new $Bitmap but their bytes were really written -> expect 'undetectable_damage'",
        f"new-generation records at old directory record numbers reuse the old sequence numbers; "
        f"{len(colls)} new index entries carry an (recno, seq) identical to an old directory's reference "
        "(listed in new_generation_index_collisions); old placeholder dirs must not be named from them",
    ]
    return disk, finish_truth("windows_installed", seed, disk, [old, new], [old], ow, [new], parts, notes,
                              extra=dict(new_generation_index_collisions=colls,
                                         new_deleted_ranges=merge_ranges(new.deleted_ranges)))


def _sc_compressed(seed):
    rng = random.Random(f"ce:{seed}")
    size = 24 * MiB
    disk = Disk(size)
    lba = 2048
    psec = size // SECTOR - lba
    parts = [(True, 0x07, lba, psec)]
    disk.write(0, mbr_sector(parts, 0x3C0FFEE5))
    cs = 4096
    ncl = (psec - 1) * SECTOR // cs
    vol = Volume(disk, start=lba * SECTOR, part_sectors=psec, cluster_size=cs, serial=0x5EC0DE5EC0DE0001,
                 label="Sıkıştırma", fmt_time=ft(2012, 5, 7, 9, 30, 0), seed_tag=f"cevol:{seed}",
                 mft_extents=[(3072, 64)], mftmirr_lcn=ncl // 2, logfile_lcn=16, logfile_size=1 * MiB,
                 meta_hint=280, data_hint=400, role="old", name="old")
    g = TreeGen(rng, vol.root)
    tops = g.random_tree(40, 4, max_depth=3)
    cd = g.dir(vol.root, "Sıkıştırılmış")
    U = 16 * cs

    def comp(parent, name, data, note, gap=False):
        f = g.file(parent, name, data, "compressed")
        f.si_attrs |= FA_COMPRESSED
        f.cu_gap = gap
        f.note = note
        return f

    comp(cd, "uzun rapor metni.txt", text_bytes(rng, 300_000), "all units LZNT1-compressed, partial last unit")
    t3 = bytearray(text_bytes(rng, U))
    t3[8192:12288] = rng.randbytes(4096)
    mixed = text_bytes(rng, U) + rng.randbytes(U) + bytes(U) + bytes(t3) + text_bytes(rng, 20_000)
    comp(cd, "karışık içerik.bin", mixed, "units: compressed, raw (16 clusters), all-zero (fully sparse), compressed "
         "with one stored (uncompressed) 4 KiB chunk, partial compressed tail")
    comp(cd, "küçük not.txt", text_bytes(rng, 10_000), "one unit: 1 cluster + 15 sparse")
    comp(cd, "parçalı sıkıştırılmış.log", text_bytes(rng, 420_000), "compressed, units scattered on disk", gap=True)
    comp(cd, "rastgele.dat", rng.randbytes(100_000), "incompressible: raw unit + short last unit whose LZNT1 "
         "stream consists of stored chunks only")
    comp(cd, "sıfırlarla dolu.vhd", bytes(200_000), "only zeros: every unit sparse, no clusters allocated")
    comp(tops[0], "toplantı tutanağı.docx", text_bytes(rng, 70_000), "compressed file outside the compressed dir")
    ef = g.dir(vol.root, "Gizli")
    e1 = g.file(ef, "şifreli_maaşlar.xlsx", rng.randbytes(53_248), "contiguous")
    e1.efs, e1.si_attrs = True, FA_ARCHIVE | FA_ENCRYPTED
    e1.note = "EFS-encrypted (stream content is ciphertext)"
    vol.set_users(topo_order(rng, vol.root))
    vol.build()
    return disk, finish_truth("compressed_efs", seed, disk, [vol], [vol], [], [], parts, [
        "intact volume, 4 KiB clusters; LZNT1 compressed $DATA: flag 0x0001, compression unit 4 (16 clusters = "
        "64 KiB), 0x48 attribute header with compressed size; SI attribute 0x800",
        "EFS file: $DATA flag 0x4000, SI attribute 0x4000, $LOGGED_UTILITY_STREAM '$EFS' (opaque stand-in); "
        "expect encrypted_raw = raw stored bytes",
    ])


_BUILDERS = {"plain": _sc_plain, "quickformat_same_offset": _sc_quickformat,
             "repartitioned_shift": _sc_repartitioned, "fragmented_and_sparse": _sc_fragmented,
             "windows_installed": _sc_windows_installed, "compressed_efs": _sc_compressed}


def build_disk(scenario: str, seed: int = 1):
    if scenario not in _BUILDERS:
        raise ValueError(f"unknown scenario {scenario!r}; choose from {', '.join(SCENARIOS)}")
    return _BUILDERS[scenario](seed)


def build(scenario: str, path: str, seed: int = 1) -> dict:
    """Build `scenario`, write the raw image to `path`, return the ground-truth dict."""
    disk, truth = build_disk(scenario, seed)
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    with open(path, "wb") as f:
        f.write(disk.buf)
    return truth


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("scenario", help=" | ".join(SCENARIOS) + " | all")
    ap.add_argument("out_img", help="image path (or output directory for 'all')")
    ap.add_argument("out_truth", nargs="?", help="truth JSON path")
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args(argv)
    if a.scenario == "all":
        os.makedirs(a.out_img, exist_ok=True)
        for sc in SCENARIOS:
            t = build(sc, os.path.join(a.out_img, f"{sc}.img"), a.seed)
            with open(os.path.join(a.out_img, f"{sc}_truth.json"), "w", encoding="utf-8") as f:
                json.dump(t, f, ensure_ascii=False, indent=1)
            print(f"{sc}: {t['image_size'] // MiB} MiB, files={len(t['files'])}, expect={t['expect_counts']}")
        return 0
    if not a.out_truth:
        ap.error("OUT_truth.json required")
    t = build(a.scenario, a.out_img, a.seed)
    with open(a.out_truth, "w", encoding="utf-8") as f:
        json.dump(t, f, ensure_ascii=False, indent=1)
    print(f"{a.scenario}: {t['image_size'] // MiB} MiB, files={len(t['files'])}, expect={t['expect_counts']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
