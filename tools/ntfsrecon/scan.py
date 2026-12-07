"""Single sequential pass over the image: store every plausible FILE record, INDX block and NTFS
boot sector (512-byte aligned) into a SQLite case database. Resumable."""
from __future__ import annotations

import os
import sqlite3
import sys
import time

from . import ntfs, rawio
from . import progress as progress_mod
from .i18n import L

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS records(off INTEGER PRIMARY KEY, size INTEGER, recno INTEGER, raw BLOB);
CREATE TABLE IF NOT EXISTS indx(off INTEGER PRIMARY KEY, size INTEGER, raw BLOB);
CREATE TABLE IF NOT EXISTS boots(off INTEGER PRIMARY KEY, raw BLOB);
CREATE INDEX IF NOT EXISTS records_recno ON records(recno);
"""

MAX_STRUCT = 65536


def open_case(case_dir: str) -> sqlite3.Connection:
    os.makedirs(case_dir, exist_ok=True)
    db = sqlite3.connect(os.path.join(case_dir, "case.sqlite"))
    db.executescript(SCHEMA)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=NORMAL")
    return db


def meta_get(db: sqlite3.Connection, key: str, default: str | None = None) -> str | None:
    row = db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return row[0] if row else default


def meta_set(db: sqlite3.Connection, key: str, value) -> None:
    db.execute("INSERT OR REPLACE INTO meta(key,value) VALUES(?,?)", (key, str(value)))


def image_size(path: str) -> int:
    fd = rawio.open_ro(path)
    try:
        return rawio.size_of(fd)
    finally:
        os.close(fd)


def _find_aligned(buf: bytes, sig: bytes, base: int, delta: int, limit: int):
    """Yield positions p in buf (p < limit) where buf[p:]==sig and (base+p-delta) % 512 == 0."""
    p = buf.find(sig, 0, limit + len(sig) - 1)
    while p != -1 and p < limit:
        if (base + p - delta) % ntfs.SECTOR == 0:
            yield p
        p = buf.find(sig, p + 1, limit + len(sig) - 1)


def scan(image: str, case_dir: str, chunk_mib: int = 32, start: int | None = None, end: int | None = None,
         progress=True) -> dict:
    db = open_case(case_dir)
    img_abs = os.path.abspath(image)
    prev = meta_get(db, "image")
    if prev and prev != img_abs:
        raise SystemExit(L(f"Case already belongs to image {prev}", f"Bu vaka klasörü başka bir imaja ait: {prev}"))
    total = image_size(image)
    meta_set(db, "image", img_abs)
    meta_set(db, "image_size", total)
    if start is None:
        start = int(meta_get(db, "scan_pos", "0"))
    if end is None or end > total:
        end = total
    chunk = chunk_mib * 1024 * 1024
    counts = {"records": 0, "indx": 0, "boots": 0}
    t0 = time.time()
    last_print = 0.0
    fd = rawio.open_ro(image)
    try:
        pos = start - start % ntfs.SECTOR
        while pos < end:
            want = min(chunk, end - pos)
            buf = rawio.pread(fd, want + MAX_STRUCT, pos)
            if not buf:
                break
            limit = min(want, len(buf))
            recs, idxs, boots = [], [], []
            for p in _find_aligned(buf, b"FILE", pos, 0, limit):
                q = ntfs.mft_header_quick(buf[p:p + 0x40])
                if q and p + q[0] <= len(buf):
                    recs.append((pos + p, q[0], q[1], bytes(buf[p:p + q[0]])))
            for p in _find_aligned(buf, b"INDX", pos, 0, limit):
                sz = ntfs.indx_header_quick(buf[p:p + 0x40])
                if sz and p + sz <= len(buf):
                    idxs.append((pos + p, sz, bytes(buf[p:p + sz])))
            for p in _find_aligned(buf, b"NTFS    ", pos, 3, limit + 3):
                s = p - 3
                if s >= 0 and s + 512 <= len(buf) and s < limit and ntfs.parse_boot(buf[s:s + 512], pos + s):
                    boots.append((pos + s, bytes(buf[s:s + 512])))
            db.executemany("INSERT OR REPLACE INTO records(off,size,recno,raw) VALUES(?,?,?,?)", recs)
            db.executemany("INSERT OR REPLACE INTO indx(off,size,raw) VALUES(?,?,?)", idxs)
            db.executemany("INSERT OR REPLACE INTO boots(off,raw) VALUES(?,?)", boots)
            counts["records"] += len(recs)
            counts["indx"] += len(idxs)
            counts["boots"] += len(boots)
            pos += want
            meta_set(db, "scan_pos", pos)
            db.commit()
            now = time.time()
            rate_now = (pos - start) / max(now - t0, 1e-6) / 1e6
            progress_mod.update(done=pos - start, total=max(end - start, 1),
                                detail=f"{pos / 1e9:.1f} / {total / 1e9:.1f} GB  ·  {rate_now:.0f} MB/s  ·  "
                                       + L("MFT records", "MFT kaydı")
                                       + f" {counts['records']:,}  ·  INDX {counts['indx']:,}")
            if progress and (now - last_print > 2 or pos >= end):
                last_print = now
                rate = (pos - start) / max(now - t0, 1e-6) / 1e6
                eta = (end - pos) / max(rate * 1e6, 1)
                sys.stderr.write(f"\r  {pos / total * 100:6.2f}%  {rate:7.1f} MB/s  "
                                 f"FILE={counts['records']} INDX={counts['indx']} NTFS-boot={counts['boots']}  "
                                 + L(f"~{eta / 60:.0f} min left   ", f"kalan ~{eta / 60:.0f} dk   "))
                sys.stderr.flush()
    finally:
        os.close(fd)
    if progress:
        sys.stderr.write("\n")
    if pos >= total:
        meta_set(db, "scan_complete", "1")
    db.commit()
    tot = {k: db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
           for k, t in (("records", "records"), ("indx", "indx"), ("boots", "boots"))}
    db.close()
    return tot
