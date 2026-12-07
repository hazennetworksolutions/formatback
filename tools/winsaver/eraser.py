"""Secure erase of a disk the owner wants to sell or give away. The ONLY module of FormatBack that opens a disk
for writing; nothing else imports it except core.cmd_erase.

Method (v1, from inside Windows; see tools/DESIGN.md, "Secure erase"):
  1. samples  1024 sectors spread over the disk (always the first and the last) are read and their SHA-256
              noted (not their content): the report can then say how many of them held data before.
  2. write    one pass of zeros over every addressable sector, 4 MiB at a time, unbuffered and write-through.
              NIST SP 800-88 Rev. 2 (2025): more passes add nothing. A chunk that fails is written sector by
              sector; sectors that still fail are recorded and the run stops to ask a human (CONTINUE).
  3. verify   the whole disk is read back; every byte must be zero. Non-zero or unreadable sectors are recorded.

Status (never better than what was read back):
  CLEARED     every sector written and read back as zero
  PARTIAL     some sectors could not be written, or read back non-zero / unreadable (the disk must not be sold)
  FAILED      a large part read back non-zero: the disk ignored the writes
  INCOMPLETE  stopped before the end (resumable with the same step)

Limits that no host overwrite can reach (said in every report): sectors the disk retired itself (G-list), a
hidden HPA/DCO area (Windows cannot check it), the spare area of SSDs / USB sticks / SD cards and the flash of
hybrid drives. The run is resumable: progress is saved in a small JSON file after every few seconds of writes.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import mmap
import os
import random
import time

from .i18n import _

CHUNK = 4 << 20
SAMPLES = 1024
SAVE_EVERY = 3.0                    # seconds between progress saves
FAIL_FRACTION = 0.01                # more than this much of the disk non-zero after the write: FAILED
MAX_WRITE_ERRORS = 20000            # sectors; beyond this the disk is dying: stop for good
STATE_VERSION = 1
CLEARED, PARTIAL, FAILED, INCOMPLETE = "CLEARED", "PARTIAL", "FAILED", "INCOMPLETE"


class DiskIOError(Exception):
    def __init__(self, kind: str, code: int = 0, msg: str = ""):
        super().__init__(f"{kind} ({code}) {msg}")
        self.kind = kind            # 'bad' (this sector), 'gone' (device lost), 'fatal' (cannot write at all)
        self.code = code


# ============================================================================================== devices
class FileDevice:
    """A plain file as a disk (tests, demo)."""

    def __init__(self, path: str, sector_size: int = 512):
        self.f = open(path, "r+b")
        self.size = os.path.getsize(path)
        self.sector_size = sector_size

    def read(self, off: int, n: int) -> bytes:
        self.f.seek(off)
        return self.f.read(min(n, self.size - off))

    def write(self, off: int, data) -> None:
        self.f.seek(off)
        self.f.write(data)
        self.f.flush()

    def close(self) -> None:
        self.f.close()


class WinDiskWriter:
    """\\\\.\\PhysicalDriveN opened for READ and WRITE, unbuffered and write-through, page-aligned buffers.
    The disk must be offline (no volume mounted) and its read-only attribute cleared before this is opened."""

    GENERIC_RW = 0x80000000 | 0x40000000
    SHARE_RW = 0x1 | 0x2
    OPEN_EXISTING = 3
    FLAGS = 0x20000000 | 0x80000000          # FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH
    IOCTL_DISK_GET_LENGTH_INFO = 0x0007405C
    IOCTL_DISK_GET_DRIVE_GEOMETRY_EX = 0x000700A0
    BAD = {23, 25, 27, 29, 30, 31, 483, 1117}        # CRC, seek, not found, write fault, read fault, general, hw, I/O
    FATAL = {5: "access denied (a volume on the disk is open)", 19: "the disk is write-protected (read-only)"}

    def __init__(self, number: int):
        import ctypes
        from ctypes import wintypes as wt
        self.ct, self.wt = ctypes, wt
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.CreateFileW.restype = wt.HANDLE
        k.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, wt.LPVOID, wt.DWORD, wt.DWORD, wt.HANDLE]
        k.ReadFile.argtypes = [wt.HANDLE, wt.LPVOID, wt.DWORD, ctypes.POINTER(wt.DWORD), wt.LPVOID]
        k.WriteFile.argtypes = [wt.HANDLE, wt.LPVOID, wt.DWORD, ctypes.POINTER(wt.DWORD), wt.LPVOID]
        k.SetFilePointerEx.argtypes = [wt.HANDLE, ctypes.c_longlong, ctypes.POINTER(ctypes.c_longlong), wt.DWORD]
        k.DeviceIoControl.argtypes = [wt.HANDLE, wt.DWORD, wt.LPVOID, wt.DWORD, wt.LPVOID, wt.DWORD,
                                      ctypes.POINTER(wt.DWORD), wt.LPVOID]
        k.CloseHandle.argtypes = [wt.HANDLE]
        self.k = k
        self.path = rf"\\.\PhysicalDrive{int(number)}"
        h = k.CreateFileW(self.path, self.GENERIC_RW, self.SHARE_RW, None, self.OPEN_EXISTING, self.FLAGS, None)
        if h is None or h == wt.HANDLE(-1).value:
            raise OSError(ctypes.get_last_error(), f"{self.path} could not be opened for writing")
        self.h = h
        self.size = int.from_bytes(self._ioctl(self.IOCTL_DISK_GET_LENGTH_INFO, 8)[:8], "little")
        self.sector_size = int.from_bytes(self._ioctl(self.IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, 256)[20:24],
                                          "little") or 512
        self.wbuf = mmap.mmap(-1, CHUNK)       # page aligned, zero-filled; data to write is copied into it
        self.rbuf = mmap.mmap(-1, CHUNK)
        self.cw = (ctypes.c_char * CHUNK).from_buffer(self.wbuf)
        self.cr = (ctypes.c_char * CHUNK).from_buffer(self.rbuf)

    def _ioctl(self, code, outsize):
        out = self.ct.create_string_buffer(outsize)
        ret = self.wt.DWORD()
        if not self.k.DeviceIoControl(self.h, code, None, 0, out, outsize, self.ct.byref(ret), None):
            raise OSError(self.ct.get_last_error(), f"DeviceIoControl {code:#x}")
        return out.raw[:ret.value]

    def _err(self, what: str):
        e = self.ct.get_last_error()
        if e in self.FATAL:
            return DiskIOError("fatal", e, self.FATAL[e])
        return DiskIOError("bad" if e in self.BAD else "gone", e, what)

    def _seek(self, off: int):
        if off % self.sector_size or not self.k.SetFilePointerEx(self.h, off, None, 0):
            raise self._err("seek failed")

    def write(self, off: int, data) -> None:
        n = len(data)
        if n % self.sector_size or n > CHUNK:
            raise ValueError("unaligned write")
        if self.wbuf[:n] != data:
            self.wbuf[:n] = data
        self._seek(off)
        done = self.wt.DWORD()
        if not self.k.WriteFile(self.h, self.cw, n, self.ct.byref(done), None) or done.value != n:
            raise self._err("write error")

    def read(self, off: int, n: int) -> bytes:
        n = min(n, self.size - off, CHUNK)
        if n <= 0:
            return b""
        self._seek(off)
        got = self.wt.DWORD()
        if not self.k.ReadFile(self.h, self.cr, n, self.ct.byref(got), None):
            raise self._err("read error")
        return bytes(self.rbuf[:got.value])

    def close(self) -> None:
        if getattr(self, "_closed", False):
            return
        self._closed = True
        try:
            self.cw = self.cr = None
            self.wbuf.close()
            self.rbuf.close()
        finally:
            self.k.CloseHandle(self.h)


def open_writer(number: int):
    """Replaced by the demo backend."""
    return WinDiskWriter(number)


def set_writable(number: int, writable: bool) -> None:
    """Clear (or set back) the disk's read-only attribute. The disk stays OFFLINE: no volume is mounted.
    Replaced by the demo backend."""
    from . import windisk as W
    W.ps(f"Set-Disk -Number {int(number)} -IsReadOnly ${'false' if writable else 'true'}; 'null'")


# ============================================================================================== engine
def _add(ranges: list, off: int, n: int) -> None:
    if ranges and ranges[-1][0] + ranges[-1][1] == off:
        ranges[-1][1] += n
    else:
        ranges.append([off, n])


def _total(ranges: list) -> int:
    return sum(n for _o, n in ranges)


def hs(n) -> str:
    n = float(n or 0)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1000 or u == "TB":
            return f"{n:.1f} {u}" if u != "B" else f"{int(n)} B"
        n /= 1000
    return str(n)


class Eraser:
    def __init__(self, dev, state_path: str, identity: str, log=print, on_progress=None, on_phase=None,
                 should_stop=None, clock=time.monotonic):
        self.dev, self.path, self.identity = dev, state_path, identity
        self.log = log
        self.on_progress = on_progress or (lambda f, t: None)
        self.on_phase = on_phase or (lambda i, label: None)
        self.should_stop = should_stop or (lambda: False)
        self.clock = clock
        self.ss = dev.sector_size
        self.zeros = bytes(CHUNK)
        self.st = self._load()

    # ------------------------------------------------------------------ state
    def _load(self) -> dict:
        try:
            with open(self.path, encoding="utf-8") as f:
                st = json.load(f)
        except (OSError, ValueError):
            st = None
        if st and st.get("identity") == self.identity and st.get("size") == self.dev.size \
                and st.get("sector") == self.ss and not st.get("finished"):
            st["resumes"] = st.get("resumes", 0) + 1
            return st
        return dict(version=STATE_VERSION, identity=self.identity, size=self.dev.size, sector=self.ss,
                    started=dt.datetime.now().isoformat(timespec="seconds"),
                    started_utc=dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                    samples=None, write_pos=0, write_errors=[], verify_pos=0, verify_nonzero=[],
                    verify_unreadable=[], resumes=0, seconds=0.0, finished=None)

    def save(self) -> None:
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.st, f, indent=1)
        os.replace(tmp, self.path)

    # ------------------------------------------------------------------ phases
    def _samples(self) -> str | None:
        if self.st["samples"] is not None:
            return None
        nsec = self.dev.size // self.ss
        rnd = random.Random(self.identity)
        secs = sorted({0, nsec - 1} | {rnd.randrange(nsec) for _i in range(min(SAMPLES, nsec) - 2)})
        out, data_n, unread = [], 0, 0
        for s in secs:
            if self.should_stop():
                return "stopped"
            try:
                b = self.dev.read(s * self.ss, self.ss)
            except DiskIOError as e:
                if e.kind != "bad":
                    return "gone" if e.kind == "gone" else self._fatal(e)
                unread += 1
                continue
            nz = b.count(0) != len(b)
            data_n += nz
            out.append([s, hashlib.sha256(b).hexdigest()[:16], nz])
        self.st["samples"] = dict(count=len(secs), with_data=data_n, unreadable=unread, list=out)
        self.save()
        return None

    def _fatal(self, e: DiskIOError):
        raise RuntimeError(_("The disk refused the write: {m}", "Disk yazmayı reddetti: {m}").format(m=e))

    def _progress(self, phase: int, pos: int, t0: float, p0: int) -> None:
        size = self.dev.size
        el = max(self.clock() - t0, 1e-6)
        rate = (pos - p0) / el
        left = (size - pos) / rate if rate > 0 else 0
        if phase == 2:
            left += size / rate if rate > 0 else 0          # the read-back still comes
        frac = (pos / size) * 0.5 + (0.5 if phase == 3 else 0.0)
        what = _("Writing zeros", "Sıfır yazılıyor") if phase == 2 else _("Reading back", "Geri okunuyor")
        self.on_progress(frac, f"{what} {hs(pos)} / {hs(size)} · {hs(rate)}/s · ~{int(left // 60)} "
                               f"{_('min left', 'dk kaldı')}")

    def _write(self, confirmed: bool) -> str | None:
        size, ss = self.dev.size, self.ss
        pos = self.st["write_pos"]
        if pos >= size:
            return None
        self.on_phase(2, _("Writing zeros", "Sıfır yazılıyor"))
        t0, p0, last = self.clock(), pos, self.clock()
        while pos < size:
            if self.should_stop():
                self.st["write_pos"] = pos
                self.save()
                return "stopped"
            n = min(CHUNK, size - pos)
            try:
                self.dev.write(pos, self.zeros[:n] if n < CHUNK else self.zeros)
            except DiskIOError as e:
                if e.kind == "fatal":
                    self._fatal(e)
                if e.kind == "gone":
                    self.st["write_pos"] = pos
                    self.save()
                    return "gone"
                new = 0
                for s in range(pos, pos + n, ss):                   # this chunk, sector by sector
                    try:
                        self.dev.write(s, self.zeros[:ss])
                    except DiskIOError as e2:
                        if e2.kind == "fatal":
                            self._fatal(e2)
                        if e2.kind == "gone":
                            self.st["write_pos"] = pos
                            self.save()
                            return "gone"
                        _add(self.st["write_errors"], s, ss)
                        new += 1
                pos += n
                self.st["write_pos"] = pos
                self.save()
                if new and _total(self.st["write_errors"]) // ss > MAX_WRITE_ERRORS:
                    return "failing"
                if new and not confirmed:
                    return "need_confirm"
                continue
            pos += n
            now = self.clock()
            if now - last >= SAVE_EVERY:
                self.st["write_pos"] = pos
                self.st["seconds"] += now - last
                self.save()
                last = now
                self._progress(2, pos, t0, p0)
        self.st["write_pos"] = pos
        self.st["seconds"] += self.clock() - last
        self.save()
        return None

    def _verify(self) -> str | None:
        size, ss = self.dev.size, self.ss
        pos = self.st["verify_pos"]
        if pos >= size:
            return None
        self.on_phase(3, _("Reading everything back", "Her yer geri okunuyor"))
        t0, p0, last = self.clock(), pos, self.clock()
        while pos < size:
            if self.should_stop():
                self.st["verify_pos"] = pos
                self.save()
                return "stopped"
            n = min(CHUNK, size - pos)
            try:
                b = self.dev.read(pos, n)
                if len(b) != n:
                    raise DiskIOError("bad", 0, "short read")
                if b != (self.zeros if n == CHUNK else self.zeros[:n]):
                    for i in range(0, n, ss):
                        if b[i:i + ss].count(0) != ss:
                            _add(self.st["verify_nonzero"], pos + i, ss)
            except DiskIOError as e:
                if e.kind == "fatal":
                    self._fatal(e)
                if e.kind == "gone":
                    self.st["verify_pos"] = pos
                    self.save()
                    return "gone"
                for s in range(pos, pos + n, ss):
                    try:
                        b = self.dev.read(s, ss)
                        if len(b) != ss:
                            raise DiskIOError("bad", 0, "short read")
                        if b.count(0) != ss:
                            _add(self.st["verify_nonzero"], s, ss)
                    except DiskIOError as e2:
                        if e2.kind == "gone":
                            self.st["verify_pos"] = pos
                            self.save()
                            return "gone"
                        _add(self.st["verify_unreadable"], s, ss)
            pos += n
            now = self.clock()
            if now - last >= SAVE_EVERY:
                self.st["verify_pos"] = pos
                self.st["seconds"] += now - last
                self.save()
                last = now
                self._progress(3, pos, t0, p0)
        self.st["verify_pos"] = pos
        self.st["seconds"] += self.clock() - last
        self.save()
        return None

    def run(self, confirmed: bool = False) -> str:
        """'done', 'stopped', 'gone', 'need_confirm' (a sector could not be written), 'failing'."""
        self.on_phase(1, _("Checking the disk", "Disk kontrol ediliyor"))
        for step in (self._samples, lambda: self._write(confirmed), self._verify):
            r = step()
            if r:
                return r
        if not self.st["finished"]:
            self.st["finished"] = dt.datetime.now().isoformat(timespec="seconds")
            self.st["finished_utc"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
            self.save()
        return "done"

    # ------------------------------------------------------------------ result
    def status(self) -> str:
        return status_of(self.st)

    def summary(self) -> dict:
        return summary_of(self.st)


PURGED = "PURGED"          # NVMe Sanitize: the drive erased itself, every sample changed


def status_of(st: dict) -> str:
    """The result of an erase from its saved state (also for a report made again later)."""
    if st.get("method") == "nvme-sanitize":
        return st.get("status") or INCOMPLETE
    if st["write_pos"] < st["size"] or st["verify_pos"] < st["size"] or st["samples"] is None:
        return INCOMPLETE
    nonzero = _total(st["verify_nonzero"])
    if nonzero > st["size"] * FAIL_FRACTION:
        return FAILED
    if nonzero or st["verify_unreadable"] or st["write_errors"]:
        return PARTIAL
    return CLEARED


def summary_of(st: dict) -> dict:
    if st.get("method") == "nvme-sanitize":
        return dict(st.get("summary") or {}, status=status_of(st))
    return dict(status=status_of(st), size=st["size"], sector=st["sector"], started=st["started"],
                started_utc=st.get("started_utc"), finished=st["finished"], finished_utc=st.get("finished_utc"),
                seconds=round(st["seconds"]), resumes=st["resumes"], written=st["write_pos"],
                write_error_bytes=_total(st["write_errors"]), write_errors=st["write_errors"][:200],
                verified=st["verify_pos"], nonzero_bytes=_total(st["verify_nonzero"]),
                nonzero=st["verify_nonzero"][:200], unreadable_bytes=_total(st["verify_unreadable"]),
                unreadable=st["verify_unreadable"][:200],
                samples=dict((k, v) for k, v in (st["samples"] or {}).items() if k != "list"))
