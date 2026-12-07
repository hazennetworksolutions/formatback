"""ddrescue-like imager: read the source ONCE, as gently as possible, resumable, ddrescue-compatible mapfile.

Passes
  1  forward copy in 1 MiB chunks; a failing chunk is marked non-trimmed and an exponentially growing area
     after it is skipped (left non-tried) so a damaged zone does not hammer the drive.
  2  copy whatever pass 1 skipped (still chunked, no skipping).
  3  scrape: read every non-trimmed chunk sector by sector; unreadable sectors become bad ('-').
  4  (optional, retries>0) try bad sectors again.

Stops by itself (status 'need_confirm') when the drive looks weak: read errors or a run of very slow reads
during pass 1. Passes 2-4 only run after a human typed CONTINUE. A vanished drive stops at once ('gone');
nothing is marked bad for it. The source is only ever read.
"""
from __future__ import annotations

import hashlib
import os
import time

from .i18n import _
from .mapfile import BAD, FINISHED, NON_TRIED, NON_TRIMMED, Mapfile

CHUNK = 1 << 20
SLOW_SECONDS = 5.0          # one 1 MiB read taking this long is "slow"
SLOW_STREAK = 4             # this many slow reads in a row -> stop and ask
ERRORS_STOP = 200           # this many read errors in pass 1 -> stop at once and ask (any error: ask after it)


class ReadError(Exception):
    def __init__(self, kind: str, code: int = 0, msg: str = ""):
        super().__init__(f"{kind} ({code}) {msg}")
        self.kind = kind        # 'bad' (media error) or 'gone' (device lost / unknown)
        self.code = code


def set_file_size(f, size: int) -> None:
    """Make the image file `size` bytes long WITHOUT writing them. On Windows, Python's truncate() goes through
    the C runtime's _chsize, which extends a file by writing zeros: 1 TB of zeros before the first read.
    SetEndOfFile only moves the end of file (NTFS returns zeros for the never-written part)."""
    if os.name == "nt":
        import ctypes
        import msvcrt
        from ctypes import wintypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.SetFilePointerEx.argtypes = [wintypes.HANDLE, ctypes.c_longlong, ctypes.POINTER(ctypes.c_longlong),
                                         wintypes.DWORD]
        k32.SetEndOfFile.argtypes = [wintypes.HANDLE]
        h = msvcrt.get_osfhandle(f.fileno())
        if not k32.SetFilePointerEx(h, size, None, 0) or not k32.SetEndOfFile(h):
            raise OSError(ctypes.get_last_error(), "SetEndOfFile failed")
        k32.SetFilePointerEx(h, 0, None, 0)
    else:
        f.truncate(size)


class Imager:
    def __init__(self, reader, image_path: str, map_path: str, log=print, chunk: int = CHUNK,
                 rate_log_dir: str | None = None, clock=time.monotonic, on_progress=None, should_stop=None):
        self.r = reader
        self.size = reader.size
        self.ss = reader.sector_size
        assert chunk % self.ss == 0
        self.chunk = chunk
        self.image_path = image_path
        self.log = log
        self.clock = clock
        self.on_progress = on_progress          # on_progress(fraction, text) instead of console lines
        self.should_stop = should_stop or (lambda: False)
        self.rate_dir = rate_log_dir
        if os.path.exists(map_path):
            if not os.path.exists(image_path):
                raise RuntimeError(_("The mapfile exists but the image file does not: check by hand (data already read would be lost).", "Mapfile var ama imaj dosyası yok: elle kontrol et (okunmuş veri kayıp olurdu)."))
            self.map = Mapfile.load(map_path, self.size)
        else:
            if os.path.exists(image_path):
                raise RuntimeError(_("The image file exists but its mapfile does not: check by hand; it is not overwritten.", "İmaj dosyası var ama mapfile yok: elle kontrol et, üstüne yazmıyorum."))
            self.map = Mapfile(map_path, self.size)
            self.map.save()
        new = not os.path.exists(image_path)
        self.img = open(image_path, "r+b" if not new else "w+b", buffering=0)
        if new:
            set_file_size(self.img, self.size)
        else:
            have = os.path.getsize(image_path)
            if have > self.size:
                raise RuntimeError("The image file is larger than the disk. STOP.")
            if have < self.size:
                # an interrupted preparation (or a file that grows by writing): every byte that was really read
                # lies below the old end and is marked '+' in the map; just extend the rest
                done_end = max((p + n for p, n, st in self.map.blocks if st == FINISHED), default=0)
                if done_end > have:
                    raise RuntimeError("The map says more was read than the image holds. STOP.")
                set_file_size(self.img, self.size)
        self.errors = 0
        self.slow_streak = 0
        self.stop_reason = ""
        self._last_sync = clock()
        self._rate_f = None
        self._rate_mark = (clock(), 0)
        self.bytes_read = 0

    # ------------------------------------------------------------------ helpers
    def close(self):
        try:
            self.sync(force=True)
        finally:
            self.img.close()
            if self._rate_f:
                self._rate_f.close()

    def sync(self, force=False):
        now = self.clock()
        if force or now - self._last_sync >= 10:
            self.img.flush()
            os.fsync(self.img.fileno())   # data first, then the map that says it is there
            self.map.save()
            self._last_sync = now

    def _rate(self, npass: int, pos: int):
        if not self.rate_dir:
            return
        now = self.clock()
        t0, b0 = self._rate_mark
        if now - t0 < 10:
            return
        if self._rate_f is None or getattr(self, "_rate_pass", None) != npass:
            if self._rate_f:
                self._rate_f.close()
            self._rate_f = open(os.path.join(self.rate_dir, f"rates_pass{npass}.log"), "a", encoding="utf-8")
            self._rate_pass = npass
        rate = (self.bytes_read - b0) / max(now - t0, 1e-6)
        self._rate_f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')}  pos=0x{pos:012X}  {rate / 1e6:8.1f} MB/s  "
                           f"hata={self.errors}\n")
        self._rate_f.flush()
        self._rate_mark = (now, self.bytes_read)

    def _read(self, pos: int, n: int) -> bytes:
        t = self.clock()
        data = self.r.read(pos, n)       # may raise ReadError
        dt = self.clock() - t
        self.bytes_read += len(data)
        if n >= self.chunk // 2:
            self.slow_streak = self.slow_streak + 1 if dt >= SLOW_SECONDS else 0
        return data

    def _write(self, pos: int, data: bytes):
        self.img.seek(pos)
        mv = memoryview(data)
        while mv:
            k = self.img.write(mv)
            mv = mv[k:]

    def _progress(self, npass, pos):
        now = self.clock()
        if now - getattr(self, "_last_prog", -1e9) < 1:
            return
        t0, b0 = getattr(self, "_speed_mark", (now, self.bytes_read))
        if now - t0 >= 5:
            self._speed = (self.bytes_read - b0) / (now - t0)
            self._speed_mark = (now, self.bytes_read)
        elif not hasattr(self, "_speed_mark"):
            self._speed_mark = (now, self.bytes_read)
        self._last_prog = now
        s = self.map.summary()
        speed = getattr(self, "_speed", 0.0)
        left = s["non_tried"] if npass == 1 else s["non_tried"] + s["non_trimmed"]
        eta = f"  ~{left / speed / 60:.0f} min" if speed > 1e6 else ""
        text = (f"pass {npass} | {pos / 1e9:7.1f} / {self.size / 1e9:.1f} GB | {speed / 1e6:5.0f} MB/s | "
                f"rescued {s['rescued'] / self.size * 100:6.2f}% | unreadable {s['bad'] + s['non_trimmed']:,} B{eta}")
        if self.on_progress:
            self.on_progress(s["rescued"] / self.size, text)
        else:
            self.log("\r  " + text, end="")

    # ------------------------------------------------------------------ passes
    def _copy_pass(self, npass: int, skipping: bool, ask_on_trouble: bool) -> str:
        self.map.current_pass = npass
        skip = self.chunk
        max_skip = max(64 * self.chunk, (self.size // 1000) // self.chunk * self.chunk)
        resume_at = self.map.current_pos if skipping else 0
        for start, length in self.map.regions(NON_TRIED, resume_at):
            pos, end = max(start, resume_at), start + length
            while pos < end:
                if self.should_stop():
                    self.map.current_pos = pos
                    self.stop_reason = _("stopped by user", "kullanıcı durdurdu")
                    return "stopped"
                n = min(self.chunk - (pos % self.chunk), end - pos)   # stay chunk-aligned
                self.map.current_pos = pos
                try:
                    data = self._read(pos, n)
                except ReadError as e:
                    if e.kind != "bad":
                        self.stop_reason = _("the disk became unreachable: {e}", "disk erişilemez oldu: {e}").format(e=e)
                        return "gone"
                    self.errors += 1
                    self.map.set(pos, n, NON_TRIMMED)
                    pos += n
                    if skipping:
                        jump = min(skip, end - pos)
                        pos += jump               # left non-tried for pass 2
                        skip = min(skip * 2, max_skip)
                    self.sync()
                    if ask_on_trouble and self.errors >= ERRORS_STOP:
                        self.map.current_pos = pos
                        self.stop_reason = _("many read errors ({n})", "çok sayıda okuma hatası ({n})").format(n=self.errors)
                        return "need_confirm"
                    continue
                if len(data) < n:   # short read only at the very end of a device
                    if not data:
                        self.stop_reason = _("no data from the disk at 0x{p:X}", "diskten veri gelmedi @0x{p:X}").format(p=pos)
                        return "gone"
                    n = len(data) - len(data) % self.ss or len(data)
                    data = data[:n]
                self._write(pos, data)
                self.map.set(pos, n, FINISHED)
                pos += n
                skip = self.chunk
                self.sync()
                self._rate(npass, pos)
                self._progress(npass, pos)
                self.map.current_pos = pos
                if ask_on_trouble and self.slow_streak >= SLOW_STREAK:
                    self.stop_reason = _("the disk reads very slowly ({n} reads in a row took {s:.0f}+ s)", "disk çok yavaş okuyor ({n} okuma art arda {s:.0f} sn+)").format(n=SLOW_STREAK, s=SLOW_SECONDS)
                    return "need_confirm"
        return "ok"

    def _scrape_pass(self, npass: int, statuses: str) -> str:
        self.map.current_pass = npass
        for start, length in self.map.regions(statuses):
            for pos in range(start, start + length, self.ss):
                if self.should_stop():
                    self.stop_reason = _("stopped by user", "kullanıcı durdurdu")
                    return "stopped"
                self.map.current_pos = pos
                try:
                    data = self._read(pos, self.ss)
                except ReadError as e:
                    if e.kind != "bad":
                        self.stop_reason = _("the disk became unreachable: {e}", "disk erişilemez oldu: {e}").format(e=e)
                        return "gone"
                    self.map.set(pos, self.ss, BAD)
                    continue
                if len(data) != self.ss:
                    self.map.set(pos, self.ss, BAD)
                    continue
                self._write(pos, data)
                self.map.set(pos, self.ss, FINISHED)
                self.sync()
                self._rate(npass, pos)
                self._progress(npass, pos)
        return "ok"

    def run(self, confirmed: bool = False, retries: int = 1) -> str:
        """Returns 'done', 'need_confirm' (ask the human, then call again with confirmed=True) or 'gone'."""
        try:
            first_pass_done = self.map.current_pass > 1 or not self.map.regions(NON_TRIED)
            if not first_pass_done:
                self.log(_(">> Pass 1: fast copy (trouble areas are skipped)", ">> Geçiş 1: hızlı kopya (sorunlu bölgeler atlanır)"))
                st = self._copy_pass(1, skipping=True, ask_on_trouble=not confirmed)
                self.log("")
                if st != "ok":
                    return st
                self.map.current_pass = 2
            if not confirmed and (self.errors or self.map.regions(NON_TRIED + NON_TRIMMED)):
                self.stop_reason = _("pass 1 left unreadable areas ({m:.1f} MB)", "geçiş 1'de okunamayan bölgeler var ({m:.1f} MB)").format(
                    m=self.map.total(NON_TRIED + NON_TRIMMED) / 1e6)
                return "need_confirm"
            if self.map.regions(NON_TRIED):
                self.log(_(">> Pass 2: the skipped areas", ">> Geçiş 2: atlanan bölgeler"))
                st = self._copy_pass(2, skipping=False, ask_on_trouble=False)
                self.log("")
                if st != "ok":
                    return st
            if self.map.regions(NON_TRIMMED + "/"):
                self.log(_(">> Pass 3: trouble areas sector by sector", ">> Geçiş 3: sorunlu bölgeler sektör sektör"))
                st = self._scrape_pass(3, NON_TRIMMED + "/")
                self.log("")
                if st != "ok":
                    return st
            for i in range(retries):
                if not self.map.regions(BAD):
                    break
                self.log(_(">> Pass 4.{i}: unreadable sectors once more", ">> Geçiş 4.{i}: okunamayan sektörler bir kez daha").format(i=i + 1))
                st = self._scrape_pass(4, BAD)
                self.log("")
                if st != "ok":
                    return st
            self.map.current_status = "+"
            return "done"
        finally:
            self.close()


def sha256_file(path: str, log=print, bufsize: int = 16 << 20, on_progress=None) -> str:
    h = hashlib.sha256()
    size = os.path.getsize(path)
    done = 0
    t0 = time.monotonic()
    last = 0.0
    with open(path, "rb", buffering=0) as f:
        while True:
            b = f.read(bufsize)
            if not b:
                break
            h.update(b)
            done += len(b)
            now = time.monotonic()
            if now - last > 1:
                last = now
                text = f"SHA-256 {done / max(size, 1) * 100:5.1f}%  {done / max(now - t0, 1e-6) / 1e6:6.0f} MB/s"
                if on_progress:
                    on_progress(done / max(size, 1), text)
                else:
                    log("\r  " + text + "   ", end="")
    if not on_progress:
        log("")
    return h.hexdigest()
