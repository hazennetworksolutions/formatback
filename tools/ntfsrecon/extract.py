"""Write the reconstructed files of a volume, with timestamps, plus a manifest (CSV) and bodyfile.

Status vocabulary (see DESIGN.md): OK, SUSPECT, PARTIAL, OVERWRITTEN, INCOMPLETE, BAD_SIGNATURE, ENCRYPTED,
UNVERIFIED, ERROR, DIR, PLACEHOLDER, NO_DATA_ATTR.
"""
from __future__ import annotations

import bisect
import csv
import hashlib
import json
import os
import sys
import time
from collections import Counter, defaultdict

from . import lznt1, ntfs
from . import progress
from .i18n import L
from .analyze import Image, Ranges
from .scan import meta_get, open_case
from .tree import ORPHANS, ROOT, Node, build_tree, is_system

READ_CHUNK = 8 * 1024 * 1024
MAX_NAME_BYTES = 255
MAX_PATH_BYTES = 3800              # ext4 PATH_MAX is 4096; keep a margin
LONGPATH = "$LONGPATH"
EXT4_MAX_FILE = (16 << 40) - 4096  # 16 TiB with 4 KiB blocks
HEAD_BYTES = 1024
FT_MIN = ntfs.FILETIME_EPOCH_DIFF + 315532800 * 10_000_000     # 1980-01-01
FT_MAX = ntfs.FILETIME_EPOCH_DIFF + 2208988800 * 10_000_000    # 2040-01-01

INCOMPLETE_NOTES = ("unread_sectors", "resident_truncated", "runs_out_of_range", "unmapped_clusters", "first_extent_missing", "extent_gap",
                    "extension_missing", "bogus_size", "size_exceeds_alloc", "bad_compression_unit",
                    "reparse_wof", "reparse_dedup", "attrlist_error")
SUSPECT_NOTES = ("new_deleted", "fixup_failed", "attrlist_unreadable", "zero_clusters", "mostly_empty")


# --------------------------------------------------------------------------- names

WINDOWS = os.name == "nt"
WIN_BAD = set('<>:"/\\|?*')
WIN_RESERVED = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"} | {f"{d}{i}" for d in ("COM", "LPT")
                                                                   for i in list("123456789") + ["¹", "²", "³"]}


def _name_len(s: str, win: bool) -> int:
    # ext4: 255 bytes of UTF-8. NTFS: 255 UTF-16 code units.
    return len(s.encode("utf-16-le", "surrogatepass")) // 2 if win else len(s.encode("utf-8", "surrogatepass"))


def _cut(s: str, limit: int, win: bool) -> str:
    while s and _name_len(s, win) > limit:
        s = s[:-1]
    return s


def safe_name(name: str | None, recno: int, win: bool | None = None) -> str:
    """A name that can be created on the output file system. On Windows also: no <>:"/\\|?* (':' would
    create an alternate data stream!), no reserved device names, no trailing dot or space."""
    win = WINDOWS if win is None else win
    if not name:
        return f"$NONAME_{recno}"
    s = ntfs.escape_surrogates(name)
    if s in (".", ".."):
        s = s.replace(".", "_")
    if win:
        s = "".join("_" if (c in WIN_BAD or ord(c) < 0x20) else c for c in s)
        if s.rstrip(". ") != s:
            s = s.rstrip(". ") + "_"
        if s.split(".", 1)[0].rstrip(" ").upper() in WIN_RESERVED:
            s = "_" + s
    else:
        s = "".join("_" if (c == "/" or ord(c) < 0x20) else c for c in s)
    if s in (".", ".."):
        s = s.replace(".", "_")
    if _name_len(s, win) > MAX_NAME_BYTES:
        root, ext = os.path.splitext(s)
        if _name_len(ext, win) > 20:
            root, ext = s, ""
        tail = f"~{recno}{ext}"
        s = _cut(root, MAX_NAME_BYTES - _name_len(tail, win), win) + tail
    return s


class Namer:
    """Unique names per output directory. On Windows names differing only in case are the SAME file, so the
    check is case-insensitive there (both upper() and casefold(), to be safe with Turkish dotted/dotless i)."""

    def __init__(self, win: bool | None = None):
        self.win = WINDOWS if win is None else win
        self.used: dict[str, set[str]] = defaultdict(set)

    def _keys(self, parent: str, name: str):
        if not self.win:
            return (parent,), (name,)
        p = parent.replace("\\", "/")
        return (p.upper(), p.casefold()), (name.upper(), name.casefold())

    def _free(self, parent: str, name: str) -> bool:
        pk, nk = self._keys(parent, name)
        return not any(k in self.used[p] for p in pk for k in nk)

    def _add(self, parent: str, name: str) -> None:
        pk, nk = self._keys(parent, name)
        for p in pk:
            self.used[p].update(nk)

    def take(self, parent: str, name: str, recno: int) -> tuple[str, bool]:
        if self._free(parent, name):
            self._add(parent, name)
            return name, False
        root, ext = os.path.splitext(name)
        i = 1
        while True:
            cand = safe_name(f"{root}~{recno}{'' if i == 1 else f'_{i}'}{ext}", recno, self.win)
            if self._free(parent, cand):
                self._add(parent, cand)
                return cand, True
            i += 1


def path_under(path: str, prefix: str) -> bool:
    """Component-wise prefix test: 'Users/Ali' matches 'Users/Ali/x' but not 'Users/Alice'."""
    path = path.replace("\\", "/")
    prefix = prefix.replace("\\", "/").strip("/")
    return not prefix or path == prefix or path.startswith(prefix + "/")


def _mpath(p: str) -> str:
    """Paths in the manifest always use '/', on every OS (report/validate/carve split on '/')."""
    return p.replace(os.sep, "/") if os.sep != "/" else p


_LONG_OK: bool | None = None


def _win_long_paths() -> bool:
    global _LONG_OK
    if _LONG_OK is None:
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\FileSystem") as k:
                _LONG_OK = winreg.QueryValueEx(k, "LongPathsEnabled")[0] == 1
        except OSError:
            _LONG_OK = False
    return _LONG_OK


WIN_SHORT_PATH = 250      # stay under MAX_PATH (260) so Explorer and every program can open the file


def _path_units(full: str, win: bool) -> int:  # noqa: D401
    if not win:
        return len(os.fsencode(full))
    return len(os.path.abspath(full).encode("utf-16-le", "surrogatepass")) // 2


def _path_limit(win: bool) -> int:
    return MAX_PATH_BYTES if (not win or _win_long_paths()) else WIN_SHORT_PATH


def _path_too_long(full: str, win: bool | None = None) -> bool:
    win = WINDOWS if win is None else win
    return _path_units(full, win) > _path_limit(win)


def _fit_name(name: str, recno: int, avail: int, win: bool | None = None) -> str:
    """Shorten a $LONGPATH entry so that even its full path fits; keeps the extension and the recno."""
    win = WINDOWS if win is None else win
    if _name_len(name, win) <= avail:
        return name
    root, ext = os.path.splitext(name)
    if _name_len(ext, win) > 20:
        root, ext = name, ""
    tail = f"~{recno}{ext}"
    return _cut(root, max(avail - _name_len(tail, win), 1), win) + tail


# --------------------------------------------------------------------------- content signatures

def _ole_or_text(h: bytes) -> bool:
    # Office 97-2003, or the same extension holding a zip (renamed OOXML), RTF/HTML/CSV text exports
    return h.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") or h.startswith(b"PK") or b"\0" not in h[:512]


SIGNATURES = {
    "jpg": lambda h: h.startswith(b"\xff\xd8\xff") and h[3] >= 0xC0,     # SOI + a marker (E0, E1, DB, ...)
    "jpeg": lambda h: h.startswith(b"\xff\xd8\xff") and h[3] >= 0xC0,
    "png": lambda h: h.startswith(b"\x89PNG\r\n\x1a\n"),
    "gif": lambda h: h.startswith((b"GIF87a", b"GIF89a")),
    "pdf": lambda h: b"%PDF" in h[:1024],
    "docx": lambda h: h.startswith(b"PK"), "xlsx": lambda h: h.startswith(b"PK"),
    "pptx": lambda h: h.startswith(b"PK"), "zip": lambda h: h.startswith(b"PK"),
    "doc": _ole_or_text, "xls": _ole_or_text, "ppt": _ole_or_text,
    "mp3": lambda h: h.startswith(b"ID3") or (len(h) > 1 and h[0] == 0xFF and h[1] & 0xE0 == 0xE0),
    "mp4": lambda h: h[4:8] in (b"ftyp", b"moov", b"mdat", b"free", b"skip", b"wide"),
    "m4a": lambda h: h[4:8] == b"ftyp",
    "mov": lambda h: h[4:8] in (b"ftyp", b"moov", b"mdat", b"free", b"skip", b"wide", b"pnot"),
    "3gp": lambda h: h[4:8] == b"ftyp",
    "avi": lambda h: h.startswith(b"RIFF") and h[8:12] == b"AVI ",
    "rar": lambda h: h.startswith(b"Rar!\x1a\x07"),
    "7z": lambda h: h.startswith(b"7z\xbc\xaf\x27\x1c"),
}


def signature_ok(name: str | None, head: bytes, size: int) -> bool | None:
    """True/False for well-known types, None when the extension is not checked (or the file is tiny)."""
    if not name or size < 16 or len(head) < 16:
        return None
    ext = os.path.splitext(name)[1].lower().lstrip(".")
    chk = SIGNATURES.get(ext)
    return None if chk is None else bool(chk(head))


# --------------------------------------------------------------------------- data

def _load(db, off):
    row = db.execute("SELECT raw FROM records WHERE off=?", (off,)).fetchone()
    return ntfs.parse_mft_record(row[0], off) if row else None


def collect_data(db, t, n: Node, name: str = ""):
    """All pieces of a $DATA stream: the base record plus exactly the extension records its $ATTRIBUTE_LIST
    names. Returns (header_attr, runs, resident_value, notes)."""
    attrs = []
    notes = list(n.ext_notes)
    if not n.fixup_ok:
        notes.append("fixup_failed")
    base = _load(db, n.off)
    if base is None:
        return None, [], None, notes
    attrs.extend(base.find(ntfs.ATTR_DATA, name))
    for off in n.exts:
        rec = _load(db, off)
        if rec is None:
            continue
        attrs.extend(a for a in rec.find(ntfs.ATTR_DATA, name) if ntfs.attr_allowed(a, rec.recno, n.ext_allowed))
    if not attrs:
        return None, [], None, notes
    res = [a for a in attrs if a.resident]
    if res:
        if res[0].truncated:
            notes.append("resident_truncated")
        return res[0], [], res[0].value, notes
    attrs.sort(key=lambda a: a.start_vcn)
    hdr = attrs[0]
    if hdr.start_vcn != 0:
        notes.append("first_extent_missing")
    runs: list[ntfs.Run] = []
    expect = hdr.start_vcn
    for a in attrs:
        if a.start_vcn != expect:
            notes.append(f"extent_gap@vcn{expect}")
            if a.start_vcn < expect:     # overlapping (duplicate) extent: never mix two runlists
                continue
        runs.extend(a.runs)
        expect = a.last_vcn + 1
    return hdr, runs, None, notes


def pieces(runs: list[ntfs.Run], vcn: int, count: int, starts: list[int] | None = None):
    """Yield (lcn|None, n) covering [vcn, vcn+count); unmapped VCNs reported as ('missing', n).
    `starts` (= [r.vcn for r in runs], runs sorted) makes the lookup O(log n) instead of O(n)."""
    end = vcn + count
    cur = vcn
    i = 0
    if starts is not None:
        i = max(bisect.bisect_right(starts, vcn) - 1, 0)
    for k in range(i, len(runs)):
        r = runs[k]
        if r.vcn + r.length <= cur:
            continue
        if r.vcn >= end:
            break
        if r.vcn > cur:
            yield "missing", r.vcn - cur
            cur = r.vcn
        n = min(r.vcn + r.length, end) - cur
        yield (None if r.lcn is None else r.lcn + (cur - r.vcn)), n
        cur += n
        if cur >= end:
            return
    if cur < end:
        yield "missing", end - cur


def check_sizes(hdr, runs, vol: dict, C: int) -> tuple[int, list[str], bool]:
    """Sanity checks before anything is written. Returns (bytes to produce, notes, write_nothing)."""
    notes = []
    real = hdr.real_size
    allocated = sum(r.length for r in runs if r.lcn is not None) * C
    sparse = bool(hdr.flags & (ntfs.AF_SPARSE | ntfs.AF_COMPRESSED))
    mapped = (max((r.vcn + r.length for r in runs), default=0)) * C     # VCN space the runlist covers
    if (allocated > vol["size"] or real > EXT4_MAX_FILE or (real > vol["size"] and not sparse)
            or (sparse and real > max(mapped, hdr.alloc_size) + C)):
        notes.append("bogus_size")
        return 0, notes, True
    if hdr.flags & ntfs.AF_COMPRESSED and hdr.compression_unit and hdr.compression_unit != 4:
        notes.append("bad_compression_unit")
        return 0, notes, True
    if hdr.start_vcn == 0 and hdr.alloc_size and real > hdr.alloc_size:
        notes.append("size_exceeds_alloc")
        real = hdr.alloc_size
    return real, notes, False


def write_stream(img: Image, vol: dict, hdr, runs, resident, out_path, alloc: Ranges | None, dry: bool,
                 suspect: Ranges | None = None, unread: Ranges | None = None):
    """Returns dict(sha256, written, overlap, suspect_overlap, data_bytes, notes, head)."""
    S, C = vol["start"], vol["cluster_size"]
    readable_end = min(S + vol["size"], img.size)
    info = dict(overlap=0, suspect_overlap=0, data_bytes=0, notes=[], sha256="", written=0, head=b"",
                read_bytes=0, nonzero=False, zero_clusters=0, full_clusters=0)
    zero_c = bytes(vol["cluster_size"])

    def scan_zero(buf: bytes):
        """Whole zero clusters in data read from the image (cluster aligned). A quick format with TRIM, a full
        format or a wipe leaves zeros where the data was: such content must never be called OK."""
        mv = memoryview(buf)
        C_ = len(zero_c)
        nfull = len(buf) // C_
        for i in range(nfull):
            if mv[i * C_:(i + 1) * C_] == zero_c:
                info["zero_clusters"] += 1
            else:
                info["nonzero"] = True
        info["full_clusters"] += nfull
        rest = buf[nfull * C_:]
        if rest:
            # the file's last, partial cluster: a wiped tail (TRIM leaves the whole cluster zero, the file shows
            # only its first bytes of it) must count too - even 3 bytes of zeros where a JPEG ends with FF D9
            info["full_clusters"] += 1
            if rest.strip(b"\0"):
                info["nonzero"] = True
            else:
                info["zero_clusters"] += 1
        info["read_bytes"] += len(buf)
    h = hashlib.sha256()
    if resident is not None:
        info["data_bytes"] = len(resident)
        if not dry:
            with open(out_path, "wb") as f:
                f.write(resident)
        h.update(resident)
        info["written"] = len(resident)
        info["sha256"] = h.hexdigest()
        info["head"] = bytes(resident[:HEAD_BYTES])
        return info
    real, notes, nothing = check_sizes(hdr, runs, vol, C)
    info["notes"].extend(notes)
    if nothing:
        if not dry:
            open(out_path, "wb").close()
        info["sha256"] = h.hexdigest()
        return info
    init = min(hdr.init_size, real)
    compressed = bool(hdr.flags & ntfs.AF_COMPRESSED) and hdr.compression_unit
    if hdr.flags & ntfs.AF_ENCRYPTED:
        info["notes"].append("efs_encrypted_raw")
    nclusters = (init + C - 1) // C
    runs = sorted(runs, key=lambda r: r.vcn)
    starts = [r.vcn for r in runs]
    # overlap / range checks on allocated runs
    for lcn, n in pieces(runs, 0, nclusters, starts):
        if lcn == "missing":
            if "unmapped_clusters" not in info["notes"]:
                info["notes"].append("unmapped_clusters")
            continue
        if lcn is None:
            continue
        a, b = S + lcn * C, S + (lcn + n) * C
        info["data_bytes"] += b - a
        if b > readable_end and "runs_out_of_range" not in info["notes"]:
            info["notes"].append("runs_out_of_range")
        if alloc is not None:
            info["overlap"] += alloc.overlap(a, b)
        if suspect is not None:
            info["suspect_overlap"] += suspect.overlap(a, b)
        if unread is not None and unread.overlap(a, b) and "unread_sectors" not in info["notes"]:
            info["notes"].append("unread_sectors")
    if compressed:
        # every compression unit is read in full (all its real clusters), even past the initialized size:
        # check those clusters too, or an overwritten tail cluster would go unnoticed
        cu = 1 << hdr.compression_unit
        for lcn, n in pieces(runs, nclusters, ((nclusters + cu - 1) // cu) * cu - nclusters, starts):
            if not isinstance(lcn, int):
                continue
            a, b = S + lcn * C, S + (lcn + n) * C
            info["data_bytes"] += b - a
            if alloc is not None:
                info["overlap"] += alloc.overlap(a, b)
            if suspect is not None:
                info["suspect_overlap"] += suspect.overlap(a, b)
            if unread is not None and unread.overlap(a, b) and "unread_sectors" not in info["notes"]:
                info["notes"].append("unread_sectors")
    if info["suspect_overlap"]:
        info["notes"].append("new_deleted")
    if dry:
        return info
    f = open(out_path, "wb")
    if WINDOWS and (compressed or init < real or any(r.lcn is None for r in runs)
                    or any(l == "missing" for l, _ in pieces(runs, 0, nclusters, starts))):
        _win_set_sparse(f)   # holes stay unallocated instead of being written as zeros
    pos = 0
    head = bytearray()

    def emit(buf: bytes):
        nonlocal pos
        f.write(buf)
        h.update(buf)
        if len(head) < HEAD_BYTES:
            head.extend(buf[:HEAD_BYTES - len(head)])
        pos += len(buf)

    def zeros(n: int):
        """A hole: seek (sparse on ext4) and hash zeros."""
        nonlocal pos
        if n <= 0:
            return
        f.seek(n, 1)
        if len(head) < HEAD_BYTES:
            head.extend(b"\0" * min(n, HEAD_BYTES - len(head)))
        z = b"\0" * min(n, READ_CHUNK)
        left = n
        while left:
            k = min(left, len(z))
            h.update(z[:k])
            left -= k
        pos += n

    def copy(off: int, n: int):
        """Copy n bytes from image offset `off`; anything past the readable end becomes a hole."""
        left = n
        while left:
            k = min(left, READ_CHUNK)
            if off >= readable_end:
                zeros(left)
                return
            k = min(k, readable_end - off)
            buf = img.read(off, k)
            scan_zero(buf)
            emit(buf)
            if len(buf) < k:
                zeros(k - len(buf))
            off += k
            left -= k

    def read_clusters(lcn: int, n: int) -> bytes:
        off, nbytes = S + lcn * C, n * C
        buf = img.read(off, max(0, min(nbytes, readable_end - off)))
        scan_zero(buf)
        return buf.ljust(nbytes, b"\0")

    try:
        if compressed:
            cu = 1 << hdr.compression_unit
            for vcn in range(0, nclusters, cu):
                if pos >= init:
                    break
                want = min(cu * C, init - pos)
                ps = list(pieces(runs, vcn, cu, starts))
                real_clusters = [(l, n) for l, n in ps if isinstance(l, int)]
                nreal = sum(n for _, n in real_clusters)
                if nreal == 0:
                    zeros(want)
                    continue
                raw = b"".join(read_clusters(l, n) for l, n in real_clusters)
                if nreal >= cu:
                    emit(raw[:want])
                else:
                    try:
                        emit(lznt1.decompress(raw, cu * C)[:want])
                    except ValueError as e:
                        info["notes"].append(f"lznt1_error@vcn{vcn}:{e}")
                        zeros(want)
        else:
            for lcn, n in pieces(runs, 0, nclusters, starts):
                want = min(n * C, init - pos)
                if want <= 0:
                    break
                if not isinstance(lcn, int):
                    zeros(want)
                    continue
                copy(S + lcn * C, want)
        if pos < real:
            zeros(real - pos)
        f.truncate(real)
    finally:
        f.close()
    info["written"] = real
    info["sha256"] = h.hexdigest()
    info["head"] = bytes(head)
    # Zeros only mean "wiped" for OLD files (whose clusters a format/TRIM may have cleared). A live file of the
    # current volume (alloc is None) is read exactly as it is now: its zero areas (ISO, game data) are content.
    if alloc is not None:
        if info["read_bytes"] and not info["nonzero"]:
            info["zeroed"] = True
            info["notes"].append("all_zero")
        elif info["zero_clusters"]:
            info["notes"].append(f"zero_clusters:{info['zero_clusters']}/{info['full_clusters']}")
    elif info["full_clusters"] >= 256 and info["zero_clusters"] > info["full_clusters"] // 2:
        # a live file that is mostly empty (an unfinished, preallocated download): faithful copy, but tell
        info["notes"].append(f"mostly_empty:{info['zero_clusters'] * 100 // info['full_clusters']}%")
    return info


def status_of(info: dict, n: Node | None = None, unverified: bool = False, encrypted: bool = False,
              name: str | None = None, size: int = 0) -> str:
    notes = info["notes"]
    if info.get("error"):
        return "ERROR"
    if info["data_bytes"] and info["overlap"]:
        return "OVERWRITTEN" if info["overlap"] >= info["data_bytes"] * 0.999 else "PARTIAL"
    if info.get("zeroed") and "unread_sectors" not in notes:
        return "ZEROED"
    if any(x.startswith("lznt1_error") for x in notes):
        return "PARTIAL"
    if any(x.startswith(INCOMPLETE_NOTES) for x in notes):
        return "INCOMPLETE"
    if not encrypted and info.get("head") is not None and signature_ok(name, info.get("head", b""), size) is False:
        notes.append("bad_signature")
        return "BAD_SIGNATURE"
    if any(x.startswith(SUSPECT_NOTES) for x in notes):
        return "SUSPECT"
    if "geometry_unconfirmed" in notes:
        # the volume start / cluster size of this record's MFT fragment was guessed. A matching file-type
        # signature is NOT enough: on a real disk it matched by chance for a small fraction (under 1 %) of such files.
        return "SUSPECT"
    if unverified:
        if "unverified" not in notes:
            notes.append("unverified")
        return "UNVERIFIED"
    if encrypted:
        return "ENCRYPTED"
    return "OK"


# --------------------------------------------------------------------------- times

def ft_ns(ft):
    return ntfs.filetime_to_unix_ns(ft) if ft else None


def _sane(ft) -> int | None:
    return ft if ft and FT_MIN <= ft <= FT_MAX else None


def _win_set_sparse(f) -> None:
    try:
        import ctypes
        import msvcrt
        from ctypes import wintypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.DeviceIoControl.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD,
                                        wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
                                        wintypes.LPVOID]
        FSCTL_SET_SPARSE = 0x000900C4
        ret = wintypes.DWORD(0)
        k32.DeviceIoControl(msvcrt.get_osfhandle(f.fileno()), FSCTL_SET_SPARSE, None, 0, None, 0,
                            ctypes.byref(ret), None)
    except Exception:  # noqa: BLE001 - sparse is only a space optimisation
        pass


def _win_set_times(path: str, ctime, atime, mtime) -> bool:
    """Set creation/access/modification time from raw NTFS FILETIMEs (exact, no conversion). Works for
    directories too. Returns False on failure."""
    import ctypes
    from ctypes import wintypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.restype = wintypes.HANDLE
    k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                                wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    k32.SetFileTime.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    FILE_WRITE_ATTRIBUTES, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS = 0x100, 3, 0x02000000
    h = k32.CreateFileW(os.path.abspath(path), FILE_WRITE_ATTRIBUTES, 7, None, OPEN_EXISTING,
                        FILE_FLAG_BACKUP_SEMANTICS, None)
    if h in (None, wintypes.HANDLE(-1).value):
        return False
    try:
        def ft(v):
            return ctypes.byref(ctypes.c_uint64(v)) if v else None
        return bool(k32.SetFileTime(h, ft(ctime), ft(atime), ft(mtime)))
    finally:
        k32.CloseHandle(h)


def set_times(path: str, times) -> str | None:
    """Apply atime/mtime (and on Windows the creation time) only when plausible (1980-2040). A missing atime
    borrows mtime; with no plausible time at all nothing is set (never 1970). Returns a note or None."""
    m, a = _sane(times.mtime), _sane(times.atime)
    if m is None and a is None:
        return "time_out_of_range"
    m = m or a
    a = a or m
    if WINDOWS:
        try:
            return None if _win_set_times(path, _sane(times.ctime), a, m) else "utime_failed"
        except Exception:  # noqa: BLE001
            return "utime_failed"
    try:
        os.utime(path, ns=(ft_ns(a), ft_ns(m)))
    except (OSError, OverflowError, ValueError):
        return "utime_failed"
    return None


FIELDS = ["status", "path", "volume", "recno", "seq", "is_dir", "in_use", "size", "sha256", "overlap_bytes",
          "si_created", "si_modified", "si_mft_modified", "si_accessed",
          "fn_created", "fn_modified", "fn_mft_modified", "fn_accessed",
          "attributes", "name_source", "renamed", "ads", "links", "orig_path", "orig_name", "notes"]


def _read_done(manifest: str) -> set:
    from .validate import _repair_tail
    done = set()
    try:
        _repair_tail(manifest)
    except OSError:
        pass
    try:
        with open(manifest, encoding="utf-8", newline="") as f:
            for r in csv.DictReader(f):
                if r.get("status") == "ERROR":
                    continue          # retried on resume
                done.add((r.get("recno"), r.get("seq"), r.get("orig_path") or r.get("path")))
    except (OSError, csv.Error):
        pass
    return done


def extract(case_dir: str, out_dir: str, vol_ids=None, include_deleted=False, only: str | None = None,
            dry_run=False, include_current=False, verbose=True, resume=False, merge_summary=False) -> dict:
    log = (lambda *a: print(*a, file=sys.stderr)) if verbose else (lambda *a: None)
    db = open_case(case_dir)
    with open(os.path.join(case_dir, "analysis.json")) as f:
        analysis = json.load(f)
    img = Image(meta_get(db, "image"))
    ranges = {}
    for key, fname in (("alloc", "allocated_ranges.json"), ("suspect", "suspect_ranges.json"),
                       ("unread", "unread_ranges.json")):
        p = os.path.join(case_dir, fname)
        ranges[key] = None
        if os.path.exists(p):
            with open(p) as f:
                ranges[key] = Ranges(json.load(f))
    if analysis.get("overwrite_map") == "unverified":
        log(L("WARNING!!! Could not read the usage map of the new file system; it CANNOT BE VERIFIED whether "
              "old files were overwritten (status: UNVERIFIED). Reasons: ",
              "UYARI!!! Yeni dosya sisteminin doluluk haritası okunamadı; eski dosyaların üzerine yazılıp "
              "yazılmadığı DOĞRULANAMIYOR (durum: UNVERIFIED). Nedenler: ")
            + "; ".join(analysis.get("unverified_reasons", [])))
    vols = [v for v in analysis["volumes"]
            if (vol_ids is None and (v["role"] == "old" or include_current)) or (vol_ids is not None and v["id"] in vol_ids)]
    os.makedirs(out_dir, exist_ok=True)
    summary = {}
    for vol in vols:
        tag = f"VOL{vol['id']}_{'old' if vol['role'] == 'old' else 'current'}"
        root = os.path.join(out_dir, tag)
        log(L(f"== {tag}: start={vol['start']} cluster={vol['cluster_size']}",
              f"== {tag}: başlangıç={vol['start']} küme={vol['cluster_size']}"))
        t = build_tree(db, vol, case_dir, log, img)
        old = vol["role"] == "old"
        alloc = ranges["alloc"] if old else None
        suspect = ranges["suspect"] if old else None
        unverified = old and (vol.get("overwrite_map") == "unverified" or analysis.get("overwrite_map") == "unverified")
        namer = Namer()
        rel_memo: dict = {ROOT: ""}
        renamed: set = set()

        def rel(n: Node) -> str:
            chain = []
            cur, seen = n, set()
            while cur.key not in rel_memo:
                if cur.key in seen:
                    rel_memo[cur.key] = os.path.join(ORPHANS, namer.take(ORPHANS, f"$LOOP_{cur.recno}", cur.recno)[0])
                    chain = chain[:chain.index(cur)]
                    break
                seen.add(cur.key)
                chain.append(cur)
                pk = t.parent_key(cur)
                if pk is None:
                    # a lost placeholder dir sits directly in $ORPHANS; a real node under $ORPHANS/$DIR_<parent>
                    base = ORPHANS if (cur.placeholder or not cur.parent) else os.path.join(ORPHANS, f"$DIR_{cur.parent[0]}")
                    nm, ren = namer.take(base, safe_name(cur.name, cur.recno), cur.recno)
                    if ren:
                        renamed.add(cur.key)
                    rel_memo[cur.key] = os.path.join(base, nm)
                    chain.pop()
                    break
                cur = t.nodes[pk]
            for c in reversed(chain):
                base = rel_memo[t.parent_key(c)]
                nm, ren = namer.take(base, safe_name(c.name, c.recno), c.recno)
                if ren:
                    renamed.add(c.key)
                rel_memo[c.key] = os.path.join(base, nm)
            return rel_memo[n.key]

        counts = Counter()
        bytes_ok = 0
        dirs_to_time = []
        mpath = os.path.join(out_dir, f"{tag}.manifest.csv")
        bpath = os.path.join(out_dir, f"{tag}.bodyfile")
        done = _read_done(mpath) if resume and os.path.exists(mpath) else set()
        appending = bool(done)
        mf = open(mpath, "a" if appending else "w", newline="", encoding="utf-8")
        bf = open(bpath, "a" if appending else "w", encoding="utf-8")
        w = csv.DictWriter(mf, FIELDS)
        if not appending:
            w.writeheader()
        t0 = time.time()
        order = sorted((n for n in t.nodes.values()), key=lambda n: (not n.is_dir, str(n.key)))
        for i, n in enumerate(order):
            if n.key == ROOT:
                continue
            row = dict(volume=vol["id"], recno=n.recno, seq=n.seq, is_dir=int(n.is_dir), in_use=int(n.in_use),
                       size=n.size, name_source=n.name_source)
            times = None
            r = ""
            notes: list[str] = []
            try:
                r = rel(n)
                parts = r.split(os.sep) if r else []
                if is_system(n, parts):
                    continue
                if not n.in_use:
                    if not include_deleted:
                        counts["skipped_deleted"] += 1
                        continue
                    r = os.path.join("$DELETED", r)
                if only and not path_under(r, only):
                    continue
                logical = r
                if (str(n.recno), str(n.seq), _mpath(logical)) in done:
                    counts["resumed_skip"] += 1
                    if n.is_dir and (n.si or n.fn) and not dry_run:
                        dirs_to_time.append((os.path.join(root, logical), n.si or n.fn))
                    continue
                if _path_too_long(os.path.join(root, r)):
                    lp_base = os.path.join(root, LONGPATH)
                    avail = min(MAX_NAME_BYTES, _path_limit(WINDOWS) - _path_units(lp_base, WINDOWS) - 12)
                    nm0 = _fit_name(safe_name(f"{n.recno}_{n.name or ''}", n.recno), n.recno, avail)
                    nm, _ = namer.take(LONGPATH, nm0, n.recno)
                    r = os.path.join(LONGPATH, nm)
                    notes.append("long_path")
                    row["orig_path"] = _mpath(logical)
                path = os.path.join(root, r)
                if not resume and not dry_run and os.path.lexists(path) and not n.is_dir:
                    # never overwrite a file this run already wrote (e.g. a name the OS treats as equal)
                    base_dir, nm0 = os.path.split(r)
                    nm, _ = namer.take(base_dir, safe_name(f"{nm0}~{n.recno}", n.recno), n.recno)
                    r = os.path.join(base_dir, nm)
                    path = os.path.join(root, r)
                    notes.append("name_collision")
                row.update(path=_mpath(r), renamed=int(n.key in renamed or "name_collision" in notes))
                if n.name and safe_name(n.name, n.recno) != ntfs.escape_surrogates(n.name):
                    notes.append("name_sanitized")
                if n.name and ntfs.has_surrogates(n.name):
                    row["orig_name"] = ntfs.name_utf16_hex(n.name)
                    notes.append("name_escaped")
                if n.extra_names:
                    row["links"] = ";".join(f"{p}:{ntfs.escape_surrogates(nm)}" for p, nm in n.extra_names)
                if n.src in ("range", "sole"):
                    notes.append("geometry_unconfirmed")
                if n.reparse is not None:
                    tag_s = f"0x{n.reparse:08X}"
                    if n.reparse == ntfs.IO_REPARSE_TAG_WOF:
                        notes.append("reparse_wof")
                    elif n.reparse == ntfs.IO_REPARSE_TAG_DEDUP:
                        notes.append("reparse_dedup")
                    else:
                        notes.append(f"reparse:{tag_s}")
                si, fn = n.si, n.fn
                if si:
                    row.update(si_created=ntfs.filetime_iso(si.ctime), si_modified=ntfs.filetime_iso(si.mtime),
                               si_mft_modified=ntfs.filetime_iso(si.mftime), si_accessed=ntfs.filetime_iso(si.atime),
                               attributes=f"0x{si.attrs:X}")
                if fn:
                    row.update(fn_created=ntfs.filetime_iso(fn.ctime), fn_modified=ntfs.filetime_iso(fn.mtime),
                               fn_mft_modified=ntfs.filetime_iso(fn.mftime), fn_accessed=ntfs.filetime_iso(fn.atime))
                times = si or fn
                if n.is_dir:
                    row["status"] = "PLACEHOLDER" if n.placeholder else "DIR"
                    if not n.fixup_ok:
                        notes.append("fixup_failed")
                    if not dry_run:
                        os.makedirs(path, exist_ok=True)
                        if times:
                            dirs_to_time.append((path, times))
                    counts["dirs"] += 1
                    row["notes"] = ";".join(notes)
                else:
                    hdr, runs, resident, dnotes = collect_data(db, t, n)
                    notes.extend(dnotes)
                    ads = set()
                    if n.off is not None:
                        for o in (n.off,) + tuple(n.exts):
                            rec = _load(db, o)
                            if rec is not None:
                                ads |= {a.name for a in rec.find(ntfs.ATTR_DATA) if a.name
                                        and (o == n.off or ntfs.attr_allowed(a, rec.recno, n.ext_allowed))}
                    row["ads"] = ";".join(sorted(ntfs.escape_surrogates(a) for a in ads))
                    if not dry_run:
                        os.makedirs(os.path.dirname(path), exist_ok=True)
                    if hdr is None:
                        row["status"] = "NO_DATA_ATTR"
                        info = dict(notes=notes, sha256="", overlap=0)
                        if not dry_run:
                            open(path, "wb").close()
                    else:
                        info = write_stream(img, vol, hdr, runs, resident, path, alloc, dry_run, suspect,
                                            ranges["unread"])
                        info["notes"] = notes + info["notes"]
                        encrypted = bool(hdr.flags & ntfs.AF_ENCRYPTED) or bool(si and si.attrs & ntfs.FA_ENCRYPTED)
                        size = len(resident) if resident is not None else hdr.real_size
                        if dry_run:
                            info["head"] = None
                        row["status"] = status_of(info, n, unverified and resident is None, encrypted, n.name, size)
                        row["size"] = size
                        if row["status"] == "OK":
                            bytes_ok += row["size"]
                    row.update(sha256=info.get("sha256", ""), overlap_bytes=info.get("overlap", 0),
                               notes=";".join(info["notes"]))
                    if not dry_run and times and os.path.exists(path):
                        tn = set_times(path, times)
                        if tn:
                            row["notes"] = ";".join(filter(None, [row["notes"], tn]))
                    counts[row["status"]] += 1
            except Exception as e:  # noqa: BLE001 - one bad node must never stop the run
                row.setdefault("path", r)
                row["status"] = "ERROR"
                row["notes"] = ";".join(filter(None, [row.get("notes") or ";".join(notes),
                                                      f"error:{type(e).__name__}:{e}"]))
                counts["ERROR"] += 1
            w.writerow({k: (ntfs.escape_surrogates(v) if isinstance(v, str) else v) for k, v in row.items()})
            mt = lambda x: (ft_ns(_sane(x)) or 0) // 1_000_000_000  # noqa: E731
            bf.write("|".join(map(str, [0, f"/{row.get('path', r)}", f"{n.recno}-{n.seq}",
                                        "d/drwxr-xr-x" if n.is_dir else "r/rrw-r--r--",
                                        0, 0, row.get("size") or 0,
                                        mt(times.atime) if times else 0, mt(times.mtime) if times else 0,
                                        mt(times.mftime) if times else 0, mt(times.ctime) if times else 0])) + "\n")
            if i % 200 == 0:
                progress.update(done=i, total=max(len(order), 1),
                                detail=L(f"{tag}: {i:,} / {len(order):,} records  ·  {counts.get('OK', 0):,} good files",
                                         f"{tag}: {i:,} / {len(order):,} kayıt  ·  sağlam {counts.get('OK', 0):,} dosya"))
            if i % 2000 == 0:
                mf.flush()
                bf.flush()
                if verbose:
                    el = time.time() - t0
                    sys.stderr.write(L(f"\r  {i}/{len(order)} records, {el:.0f} s   ",
                                       f"\r  {i}/{len(order)} kayıt, {el:.0f} sn   "))
        for path, times in sorted(dirs_to_time, key=lambda x: -x[0].count(os.sep)):
            if os.path.isdir(path):
                set_times(path, times)
        mf.close()
        bf.close()
        _write_dups(db, vol, os.path.join(out_dir, f"{tag}.duplicates.csv"))
        if verbose:
            sys.stderr.write("\n")
        summary[tag] = dict(counts, bytes_ok=bytes_ok, **{k: v for k, v in t.stats.items()})
        log(f"  {dict(counts)}  " + L(f"good data: {bytes_ok / 1e9:.2f} GB", f"sağlam veri: {bytes_ok / 1e9:.2f} GB"))
    spath = os.path.join(out_dir, "summary.json")
    if merge_summary and os.path.exists(spath):
        try:
            with open(spath, encoding="utf-8") as f:
                prev = json.load(f)
            prev.update(summary)
            summary = prev
        except (OSError, ValueError):
            pass
    with open(spath, "w") as f:
        json.dump(summary, f, indent=1)
    img.close()
    db.close()
    if not dry_run:
        write_claimed_ranges(case_dir)
    return summary


def claimed_ranges(case_dir: str) -> list[list[int]]:
    """Merged byte ranges of the data runs of every OLD-volume record (any stream, any status).
    Used by the carving stage to skip content already recovered with its name."""
    with open(os.path.join(case_dir, "analysis.json")) as f:
        analysis = json.load(f)
    db = open_case(case_dir)
    out: list[tuple[int, int]] = []
    try:
        for v in analysis["volumes"]:
            if v["role"] != "old":
                continue
            S, C = v["start"], v["cluster_size"]
            end = S + v["size"]
            for (raw,) in db.execute(
                    "SELECT r.raw FROM rec_volume v JOIN records r ON r.off=v.off WHERE v.vol=?", (v["id"],)):
                rec = ntfs.parse_mft_record(raw)
                if rec is None:
                    continue
                for a in rec.find(ntfs.ATTR_DATA):
                    if a.resident:
                        continue
                    for r in a.runs:
                        if r.lcn is None:
                            continue
                        lo, hi = S + r.lcn * C, S + (r.lcn + r.length) * C
                        if hi <= end:
                            out.append((lo, hi))
    finally:
        db.close()
    return Ranges(out).to_list()


def write_claimed_ranges(case_dir: str) -> str:
    p = os.path.join(case_dir, "claimed_ranges.json")
    with open(p, "w") as f:
        json.dump(claimed_ranges(case_dir), f)
    return p


def _write_dups(db, vol: dict, path: str) -> None:
    """Records that lost the duplicate-record-number resolution in analyze (for manual review)."""
    try:
        rows = db.execute("SELECT off, recno, winner_off FROM rec_dups WHERE vol=? ORDER BY recno", (vol["id"],)).fetchall()
    except Exception:  # noqa: BLE001 - older case databases have no rec_dups table
        return
    if not rows:
        return
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["recno", "off", "winner_off", "seq", "in_use", "name"])
        for off, recno, win in rows:
            try:
                rec = _load(db, off)
                fn = rec and min(rec.file_names(), key=lambda x: x.namespace == ntfs.NS_DOS, default=None)
                w.writerow([recno, off, win, rec.seq if rec else "", int(rec.in_use) if rec else "",
                            ntfs.escape_surrogates(fn.name) if fn else ""])
            except Exception:  # noqa: BLE001
                w.writerow([recno, off, win, "", "", ""])
