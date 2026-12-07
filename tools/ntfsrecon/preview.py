"""Quick look at a disk before imaging it: is there anything worth hours of imaging?

Reads a small, bounded sample (by default at most 768 MiB) through a read(offset, size) function, so the same code
runs on a real disk opened read-only and on an image file:

  * the partition table and each partition's boot sector;
  * a window at each NTFS volume's $MFT (where the file records of the current and often of the old file system
    lie);
  * evenly spread 1 MiB samples over the rest of the disk.

In what it reads it counts NTFS file records (names, types, years), signs of an installed Windows, and how much of
the disk is all zeros. It writes nothing and decides nothing: the person decides whether to image the disk.
"""
from __future__ import annotations

import os
from collections import Counter

from .ntfs import filetime_to_unix_ns, parse_boot, parse_mft_record, parse_partitions

MIB = 1 << 20
MFT_WINDOW = 64 * MIB
MAX_UNREADABLE = 32
KINDS = {
    "photo": {"jpg", "jpeg", "heic", "heif", "png", "tif", "tiff", "bmp", "gif", "cr2", "nef", "dng", "arw", "webp"},
    "video": {"mp4", "mov", "m4v", "3gp", "3g2", "avi", "mkv", "wmv", "mts", "m2ts", "mpg", "mpeg", "vob", "flv"},
    "audio": {"mp3", "m4a", "aac", "wav", "amr", "3ga", "flac", "ogg", "opus", "wma"},
    "document": {"doc", "docx", "xls", "xlsx", "ppt", "pptx", "pdf", "odt", "ods", "odp", "rtf", "txt", "pages",
                 "numbers", "key"},
}
WINDOWS_SIGNS = {"ntoskrnl.exe", "explorer.exe", "hal.dll", "winload.exe", "pagefile.sys", "hiberfil.sys",
                 "bootmgr", "system32", "winsxs"}


def _kind(name: str) -> str:
    ext = os.path.splitext(name)[1].lower().lstrip(".")
    return next((k for k, exts in KINDS.items() if ext in exts), "other")


def _year(ft: int) -> int | None:
    ns = filetime_to_unix_ns(ft) if ft else None
    if ns is None:
        return None
    y = 1970 + int(ns // 1_000_000_000 // 31_556_952)
    return y if 1995 <= y <= 2035 else None


class _Reader:
    """Aligned, chunked reads with a total budget."""

    def __init__(self, read, size: int, sector: int, budget: int):
        self.read, self.size, self.sector, self.left = read, size, sector, budget
        self.done = 0
        self.unreadable = 0                  # pieces the disk could not read: skipped, never retried

    def get(self, off: int, n: int) -> bytes:
        off -= off % self.sector
        n = min(n, self.size - off, self.left)
        n -= n % self.sector
        if n <= 0:
            return b""
        out = bytearray()
        while len(out) < n:
            want = min(MIB, n - len(out))
            try:
                part = self.read(off + len(out), want)
            except Exception as e:  # noqa: BLE001 - a read error on a weak disk: skip, a quick look never insists
                if getattr(e, "kind", "") == "gone":
                    raise
                self.unreadable += 1
                if self.unreadable >= MAX_UNREADABLE:     # a failing disk: stop reading at once
                    self.left = 0
                    break
                out += bytes(want)                        # nothing to find in a piece that was not read
                continue
            if not part:
                break
            out += part
        self.left -= len(out)
        self.done += len(out)
        return bytes(out)


def preview(read, size: int, sector: int = 512, budget: int = 768 * MIB, should_stop=None) -> dict:
    r = _Reader(read, size, sector, budget)
    stop = should_stop or (lambda: False)
    seen: set[int] = set()                    # record offsets already counted (windows overlap)
    res = dict(size=size, partitions=[], records=0, dirs=0, deleted=0, kinds=Counter(), years=Counter(),
               examples=[], windows=False, samples=0, zero_samples=0)

    def scan(buf: bytes, base: int) -> None:
        pos = buf.find(b"FILE")
        while 0 <= pos <= len(buf) - 1024:
            if pos % 512 == 0 and base + pos not in seen:
                rec = parse_mft_record(buf[pos:pos + 4096], base + pos)
                if rec and rec.is_base:
                    seen.add(base + pos)
                    names = sorted(rec.file_names(), key=lambda f: f.namespace == 2)
                    if names:
                        name = names[0].name
                        res["records"] += 1
                        if not rec.in_use:
                            res["deleted"] += 1
                        if name.lower() in WINDOWS_SIGNS:
                            res["windows"] = True
                        if rec.is_dir:
                            res["dirs"] += 1
                        else:
                            k = _kind(name)
                            res["kinds"][k] += 1
                            si = rec.std_info()
                            y = _year(si.mtime if si else names[0].mtime)
                            if k != "other" and y:
                                res["years"][y] += 1
                            if k != "other" and len(res["examples"]) < 12 and names[0].real_size >= 20_000:
                                res["examples"].append(dict(name=name, kind=k, year=y, size=names[0].real_size))
                    pos += (rec.size if rec else 512)
                    pos = buf.find(b"FILE", pos)
                    continue
            pos = buf.find(b"FILE", pos + 1)

    for p in parse_partitions(lambda o, n: r.get(o, n), sector):
        boot = parse_boot(r.get(p.start, 512), p.start)
        info = dict(index=p.index, start=p.start, size=p.size, fs="NTFS" if boot else "?")
        res["partitions"].append(info)
        if boot and not stop():
            mft = p.start + boot.mft_lcn * boot.cluster_size
            if 0 <= mft < size:
                scan(r.get(mft, MFT_WINDOW), mft)
    if not res["partitions"]:                 # no table (wiped or a bare volume): look at the start
        boot = parse_boot(r.get(0, 512), 0)
        if boot:
            res["partitions"].append(dict(index=0, start=0, size=size, fs="NTFS"))
            scan(r.get(boot.mft_lcn * boot.cluster_size, MFT_WINDOW), boot.mft_lcn * boot.cluster_size)

    n = max(1, r.left // MIB)
    step = max(MIB, (size // n) - (size // n) % MIB)
    off = step // 2 - (step // 2) % MIB
    while off < size and r.left >= MIB and not stop():
        bad = r.unreadable
        buf = r.get(off, MIB)
        if not buf:
            break
        off += step
        if r.unreadable != bad:               # not read: neither data nor zeros
            continue
        res["samples"] += 1
        if buf.count(0) == len(buf):
            res["zero_samples"] += 1
        else:
            scan(buf, off - step)

    res["read"] = r.done
    res["unreadable"] = r.unreadable
    res["kinds"] = dict(res["kinds"])
    res["years"] = dict(sorted(res["years"].items()))
    res["zero_fraction"] = res["zero_samples"] / res["samples"] if res["samples"] else 0.0
    personal = sum(v for k, v in res["kinds"].items() if k != "other")
    if res["records"] < 10 and res["zero_fraction"] > 0.95:
        res["verdict"] = "empty"
    elif personal or res["records"] >= 1000:
        res["verdict"] = "worth"
    else:
        res["verdict"] = "unclear"
    return res
