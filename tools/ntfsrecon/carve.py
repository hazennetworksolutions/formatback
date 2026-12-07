"""Carving stage: run PhotoRec over the whole raw image and keep only content that was not recovered by name.

PhotoRec command (testdisk 7.2, non-interactive /cmd mode, run with cwd = OUT/_photorec):

    photorec /log /d OUT/_photorec/recup_dir /cmd IMAGE \
        partition_none,blocksize,512,options,paranoid,keep_corrupted_file_no,fileopt,everything,enable,dovecot,disable,wholespace,search

- `partition_none`: ignore the partition table and scan the whole disk as one "partition" that starts at byte 0.
- `blocksize,512`: search for headers on every 512-byte boundary. Without it PhotoRec guesses a block size from the
  first files it finds (32 KiB was observed on random data) and would skip headers off that grid.
- `dovecot,disable`: PhotoRec 7.2's dovecot (mail index) signature matches plain zero bytes, so on zero-filled
  areas (wiped space, and the masked live areas of a carving part) it makes hundreds of thousands of 80 KiB files of
  nothing (seen: 235,929 in one 16 GiB part). Mail index files are of no use to a person anyway.
- `wholespace`: allocated and free space (photorec cannot read NTFS anyway, but be explicit).
- photorec.log and photorec.ses land in the cwd (OUT/_photorec); nothing is written next to the image.

Offsets: PhotoRec names files `f<sector>[_<extra>].<ext>` (`b...` for kept-corrupted files), where
sector = (file start - partition start) / disk sector size. With `partition_none` the partition starts at 0, so
offset = sector * sector_size; the sector size is read from photorec.log ("sector size=512") and is 512 for image
files. Every offset is verified by comparing the carved file's first bytes with the image bytes at that offset; if
they differ, the other usual sector sizes are tried, and if none matches the file is kept (hash dedupe only) with
the note `offset_unverified`, because a wrong offset must never drop a file.

Processing is incremental: recup_dir.N is complete once recup_dir.N+1 exists (PhotoRec writes 500 files per
directory and writes one file at a time) or once PhotoRec has exited. Inside the directory PhotoRec is still
writing to, a file is also processed once it is neither the newest nor the highest-sector file there and has not
changed for SETTLE_SECONDS, so a run of very large files does not pile up.

Per carved file: start offset inside claimed_ranges -> DUP_NAMED; inside allocated_ranges -> NEW_FS; sha256 equal
to a named file of the VOLn_*.manifest.csv files or to an already kept carved file -> DUP_HASH; otherwise KEPT and
moved to OUT/CARVED/<ext>/f<byte offset>.<ext>. Dropped files are deleted (they only live in OUT/_photorec).

Resume: PhotoRec's own session resume (`/cmd resume IMAGE`) does restore photorec.ses, but the saved command ends
in `inter`, so after the remaining space is searched PhotoRec drops into its interactive menu and waits for a
keyboard. We therefore restart PhotoRec from the beginning: rows already in CARVED.manifest.csv are keyed by
offset, carved files at those offsets are deleted without a new row, kept files stay where they are, and ERROR
rows (for example the partial file cut by an interruption) are removed so those offsets are processed again.
"""
from __future__ import annotations

import csv
import glob
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time

from collections import Counter

from . import progress
from .i18n import L
from .analyze import Ranges

CARVE_DIR = "CARVED"
WORK_DIR = "_photorec"
MANIFEST = "CARVED.manifest.csv"
SUMMARY = "CARVED.summary.json"
LOCK = "CARVED.lock"
LOG_COPY = "CARVED.photorec.log"
FIELDS = ["status", "path", "ext", "size", "offset", "sha256", "photorec_name", "note"]
STATUSES = ("KEPT", "DUP_NAMED", "NEW_FS", "DUP_HASH", "ERROR")
PHOTOREC_OPTIONS = ("partition_none,blocksize,512,options,paranoid,keep_corrupted_file_no,"
                    "fileopt,everything,enable,dovecot,disable,wholespace,search")

WINDOW = 16 << 30          # carving part (address space of the image); PhotoRec reads a sparse copy of its free areas
OVERLAP = 2 << 30          # a part's copy runs this far past its end, so files starting near the end are carved whole
MAX_PARALLEL = 6           # PhotoRec processes at the same time (each uses one CPU core)
STALL_SECONDS = 10 * 60    # PhotoRec is stuck when, for this long, it keeps making files but moves less than
STALL_BYTES = 128 << 20    # this much (seen on a real disk: well under 1 MB/s in an area dense with small files)
STALL_PROGRESS = 1 << 30   # a part that got this far before getting stuck is restarted there; else the area is skipped
SKIP_BYTES = 1 << 30       # first skipped stretch; it doubles while PhotoRec keeps getting stuck right after a skip
SKIP_MAX = 8 << 30
UNIT_BUDGET = 4 * 3600.0   # a part that runs longer than this counts as stuck (a normal 16 GiB part takes minutes)
SLOW_BUDGET = 3600.0       # skipped areas get one last try of this long each, at the end
SPACE_MARGIN = 2 << 30
STATE = "CARVED.state.json"
STATE_VERSION = 2
LOG_DIR = "CARVED.photorec_logs"
POLL_SECONDS = 2.0          # how often the working dir and free space are checked while PhotoRec runs
SETTLE_SECONDS = 30.0       # a file in the active recup_dir must be unchanged this long before it is taken
STOP_GRACE_SECONDS = 60.0   # after SIGINT, wait this long before SIGTERM / SIGKILL
VERIFY_BYTES = 4096
SECTOR_SIZES = (512, 4096, 2048, 1024)
_disk_usage = shutil.disk_usage  # replaced in tests

# MPEG transport streams: PhotoRec takes any 0x47 byte for a .ts start. On a real disk one window
# gave hundreds of thousands of ".ts" files of a few KB of random data. A real stream has a sync byte 0x47 at EVERY packet:
# 188-byte packets (.ts) or 192-byte packets with a 4-byte time code first (.m2ts/.mts, camcorders).
TS_EXTS = ("ts", "m2ts", "mts", "tsv", "tsa")
TS_MIN_BYTES = 64 << 10
TS_CHECK_BYTES = 1 << 20


def junk_stream(path: str, ext: str, size: int | None = None) -> str:
    """Why a carved transport stream is not a real one ("" = looks real). Other types are never junk here."""
    if (ext or "").lower() not in TS_EXTS:
        return ""
    size = os.path.getsize(path) if size is None else size
    if size < TS_MIN_BYTES:
        return "ts_too_small"
    with open(path, "rb") as f:
        head = f.read(TS_CHECK_BYTES)
    for pk, first in ((188, 0), (192, 4)):
        n = (len(head) - first) // pk
        if n >= 64 and all(head[first + i * pk] == 0x47 for i in range(n)):
            return ""
    return "ts_no_sync"


def prune_junk(out_dir: str, log=print) -> int:
    """Remove carved transport streams that fail junk_stream() (kept by an older version), with their rows."""
    mpath = os.path.join(out_dir, MANIFEST)
    rows = _read_manifest(mpath)
    if not rows or not any(r.get("status") == "KEPT" and (r.get("ext") or "").lower() in TS_EXTS for r in rows):
        return 0
    keep, n, t = [], 0, time.time()
    for r in rows:
        if r.get("status") == "KEPT" and (r.get("ext") or "").lower() in TS_EXTS and r.get("path"):
            p = os.path.join(out_dir, *r["path"].split("/"))
            try:
                why = junk_stream(p, r["ext"]) if os.path.isfile(p) else "missing"
            except OSError:
                why = ""
            if why:
                try:
                    os.remove(p)
                except OSError:
                    pass
                n += 1
                if time.time() - t > 15:
                    t = time.time()
                    log(L(f"  removing fake .ts files: {n:,}", f"  sahte .ts dosyaları siliniyor: {n:,}"))
                continue
        keep.append(r)
    _write_manifest(mpath + ".tmp", keep)
    os.replace(mpath + ".tmp", mpath)
    log(L(f"Removed {n:,} fake .ts files (random data, no MPEG sync bytes).",
          f"{n:,} sahte .ts dosyası silindi (rastgele veri, MPEG senkron baytı yok)."))
    return n


_NAME_RE = re.compile(r"^([fb])(\d+)(?:_(.*?))?(?:\.([A-Za-z0-9_+\-]{1,32}))?$", re.S)
_RECUP_RE = re.compile(r"^recup_dir\.(\d+)$")


class CarveError(RuntimeError):
    """Fatal problem before carving could start (message is in Turkish, for the user)."""


def parse_photorec_name(name: str):
    """'f0012345_Title.pdf' -> (sector, ext, extra, broken) or None when it is not a carved file name."""
    m = _NAME_RE.match(name)
    if not m:
        return None
    return int(m.group(2)), m.group(4) or "", m.group(3), m.group(1) == "b"


def ext_dir(ext: str) -> str:
    e = re.sub(r"[^a-z0-9_+\-]", "_", ext.lower())[:32]
    return e or "noext"


def kept_name(offset: int, ext: str) -> str:
    return f"f{offset}.{ext}" if ext else f"f{offset}"


def _argv0(photorec: str) -> list[str]:
    # a Python stand-in (the tests' fake PhotoRec) cannot be started directly on Windows
    return [sys.executable, photorec] if photorec.lower().endswith(".py") else [photorec]


def photorec_command(photorec: str, image: str, recup_base: str) -> list[str]:
    return _argv0(photorec) + ["/log", "/d", recup_base, "/cmd", image, PHOTOREC_OPTIONS]


def photorec_version(photorec: str, cwd: str) -> str:
    try:
        out = subprocess.run(_argv0(photorec) + ["/version"], cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True,
                             timeout=60, env=_env()).stdout.decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError) as e:
        return f"bilinmiyor ({e})"
    m = re.search(r"^Version:\s*(\S+)", out, re.M) or re.search(r"PhotoRec\s+(\S+)", out)
    return m.group(1).rstrip(",") if m else "bilinmiyor"


def _env() -> dict:
    env = dict(os.environ)
    # PhotoRec draws its ncurses screen even in /cmd mode and exits without a usable terminal type.
    if env.get("TERM", "") in ("", "dumb", "unknown"):
        env["TERM"] = "xterm"
    if os.name == "nt":
        # photorec_win.exe asks for elevation (manifest: highestAvailable); reading an image file does not
        # need it, so run it as the caller (already elevated under FormatBack.bat anyway)
        env["__COMPAT_LAYER"] = "RunAsInvoker"
    return env


def _resolve_photorec(photorec: str) -> str:
    if os.name == "nt" and photorec == "photorec":
        photorec = "photorec_win"
    p = shutil.which(photorec) if os.sep not in photorec else (photorec if os.access(photorec, os.X_OK) else None)
    if not p:
        raise CarveError(L(f"PhotoRec not found ('{photorec}'). On Windows: put the testdisk package "
                           f"(photorec_win.exe) into the FormatBack\\windows\\photorec folder. On Ubuntu: "
                           f"'sudo apt install testdisk', on macOS: 'brew install testdisk'. "
                           f"Or give the full path to photorec.",
                           f"PhotoRec bulunamadı ('{photorec}'). Windows'ta: FormatBack\\windows\\photorec klasörüne "
                           f"testdisk paketini koyun (photorec_win.exe). Ubuntu'da 'sudo apt install testdisk', "
                           f"macOS'ta 'brew install testdisk'. Ya da photorec'in tam yolunu verin."))
    return p


def _read_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def _write_json(path: str, obj) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=1, ensure_ascii=False)
    os.replace(tmp, path)


def _read_manifest(path: str) -> list[dict]:
    try:
        with open(path, encoding="utf-8", newline="") as f:
            return list(csv.DictReader(f))
    except (OSError, csv.Error):
        return []


def _write_manifest(path: str, rows: list[dict]) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, FIELDS, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    os.replace(tmp, path)


def _within(path: str, root: str) -> bool:
    path, root = os.path.normcase(os.path.realpath(path)), os.path.normcase(os.path.realpath(root))
    return path == root or path.startswith(root.rstrip(os.sep) + os.sep)


def _pid_alive(pid: int) -> bool:
    if os.name == "nt":
        # NEVER os.kill(pid, 0) on Windows: it calls TerminateProcess and would kill that process.
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        h = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return ctypes.get_last_error() == 5  # access denied: it exists
        try:
            code = wintypes.DWORD()
            return bool(k32.GetExitCodeProcess(h, ctypes.byref(code))) and code.value == 259  # STILL_ACTIVE
        finally:
            k32.CloseHandle(h)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def named_hashes(manifest_dir: str) -> dict[str, str]:
    """sha256 -> path of every named file in the extraction manifests (VOLn_*.manifest.csv)."""
    out: dict[str, str] = {}
    for m in sorted(glob.glob(os.path.join(manifest_dir, "VOL*_*.manifest.csv"))):
        tag = os.path.basename(m)[:-len(".manifest.csv")]
        for r in _read_manifest(m):
            sha = (r.get("sha256") or "").strip().lower()
            if sha and r.get("is_dir", "0") in ("0", ""):
                out.setdefault(sha, f"{tag}/{r.get('path', '')}")
    return out


def _hash_file(path: str) -> tuple[str, bool]:
    h = hashlib.sha256()
    nonzero = False
    with open(path, "rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
            if not nonzero and b.count(0) != len(b):
                nonzero = True
    return h.hexdigest(), not nonzero


class _Carver:
    def __init__(self, out_dir, image, claimed: Ranges, alloc: Ranges, named: dict, log):
        self.out_dir = out_dir
        self.image = image
        self.img = open(image, "rb")
        self.claimed, self.alloc, self.named = claimed, alloc, named
        self.log = log
        self.sector_size: int | None = None
        self.done_offsets: set[int] = set()
        self.kept: dict[str, str] = {}
        self.counts: Counter = Counter()
        self.mpath = os.path.join(out_dir, MANIFEST)
        self.mf = None
        self.w = None
        self.base = 0              # byte offset of the window image PhotoRec reads, within the case image

    # -- manifest
    def open_manifest(self, resume: bool) -> int:
        rows = _read_manifest(self.mpath) if resume else []
        # resume: drop ERROR rows so those offsets are processed again
        good = [r for r in rows if r.get("status") in STATUSES and r.get("status") != "ERROR"]
        _write_manifest(self.mpath, good)
        for r in good:
            try:
                self.done_offsets.add(int(r["offset"]))
            except (KeyError, ValueError):
                pass
            if r["status"] == "KEPT" and r.get("sha256"):
                self.kept.setdefault(r["sha256"], r["path"])
        self.mf = open(self.mpath, "a", encoding="utf-8", newline="")
        self.w = csv.DictWriter(self.mf, FIELDS, extrasaction="ignore")
        return len(good)

    def row(self, **r) -> None:
        self.w.writerow(r)
        self.mf.flush()
        self.counts[r["status"]] += 1

    def close(self) -> None:
        if self.mf:
            self.mf.close()
            self.mf = None
        self.img.close()

    # -- offsets
    def _matches(self, path: str, offset: int, size: int) -> bool:
        n = min(size, VERIFY_BYTES)
        if n <= 0:
            return False
        with open(path, "rb") as f:
            head = f.read(n)
        self.img.seek(offset)
        return self.img.read(n) == head

    def locate(self, path: str, sector: int, size: int) -> tuple[int, bool, str]:
        """Absolute byte offset of a carved file (partition_none -> partition starts at byte 0)."""
        first = self.sector_size or 512
        b = self.base
        if self._matches(path, b + sector * first, size):
            return b + sector * first, True, ""
        for ss in SECTOR_SIZES:
            if ss != first and self._matches(path, b + sector * ss, size):
                return b + sector * ss, True, f"sector_size={ss}"
        return b + sector * first, False, "offset_unverified"

    # -- one carved file
    def process(self, path: str) -> None:
        name = os.path.basename(path)
        p = parse_photorec_name(name)
        if p is None:
            return
        sector, ext, _extra, broken = p
        notes = ["photorec_broken"] if broken else []
        offset, size, sha = self.base + sector * (self.sector_size or 512), "", ""
        try:
            size = os.path.getsize(path)
            offset, verified, why = self.locate(path, sector, size)
            if why:
                notes.append(why)
            if offset in self.done_offsets:
                os.remove(path)  # already handled by an earlier (interrupted) run
                return
            status = None
            if verified and self.claimed.contains(offset):
                status = "DUP_NAMED"
            elif verified and self.alloc.contains(offset):
                status = "NEW_FS"
            dest_rel = ""
            if status is None:
                if junk_stream(path, ext, size):
                    os.remove(path)
                    self.done_offsets.add(offset)
                    self.counts["JUNK_SKIPPED"] += 1
                    return
                sha, zero = _hash_file(path)
                if zero:
                    # nothing but zeros: no information (in a windowed run, often zeros of a masked live area)
                    os.remove(path)
                    self.done_offsets.add(offset)
                    self.counts["ZERO_SKIPPED"] += 1
                    return
                if sha in self.named:
                    status = "DUP_HASH"
                    notes.append(f"same_as:{self.named[sha]}")
                elif sha in self.kept:
                    status = "DUP_HASH"
                    notes.append(f"same_as:{self.kept[sha]}")
                else:
                    status = "KEPT"
                    dest_rel = self._keep(path, offset, ext, sha)
                    self.kept[sha] = dest_rel
            if status != "KEPT":
                os.remove(path)
            self.done_offsets.add(offset)
            self.row(status=status, path=dest_rel, ext=ext, size=size, offset=offset, sha256=sha,
                     photorec_name=name, note=";".join(notes))
        except Exception as e:  # noqa: BLE001 - one bad file must not stop the run
            self.row(status="ERROR", path="", ext=ext, size=size, offset=offset, sha256=sha,
                     photorec_name=name, note=";".join(notes + [f"{type(e).__name__}: {e}"]))
            try:
                os.remove(path)
            except OSError:
                pass

    def _keep(self, path: str, offset: int, ext: str, sha: str) -> str:
        d = ext_dir(ext)
        os.makedirs(os.path.join(self.out_dir, CARVE_DIR, d), exist_ok=True)
        base = kept_name(offset, ext)
        stem, dot, suf = base.rpartition(".") if ext else (base, "", "")
        i = 1
        while True:
            rel = os.path.join(CARVE_DIR, d, base if i == 1 else f"{stem}_{i}{dot}{suf}")
            dest = os.path.join(self.out_dir, rel)
            if not os.path.exists(dest):
                break
            # left over from an interrupted run (moved, row not yet written): same content -> reuse it
            if os.path.getsize(dest) == os.path.getsize(path) and _hash_file(dest)[0] == sha:
                os.remove(path)
                return rel.replace(os.sep, "/")
            i += 1
        try:
            os.replace(path, dest)
        except OSError:
            shutil.move(path, dest)
        return rel.replace(os.sep, "/")    # manifest paths always use '/'

    def drop_partial(self, path: str, record: bool = True) -> None:
        """The file PhotoRec was writing when it was stopped: incomplete, will be carved again on resume."""
        name = os.path.basename(path)
        p = parse_photorec_name(name)
        if p is None:
            return
        size = ""
        try:
            size = os.path.getsize(path)
            os.remove(path)
        except OSError:
            pass
        if record:
            self.row(status="ERROR", path="", ext=p[1], size=size,
                     offset=self.base + p[0] * (self.sector_size or 512), sha256="", photorec_name=name,
                     note="interrupted_partial")


def _recup_dirs(work: str) -> list[tuple[int, str]]:
    out = []
    try:
        names = os.listdir(work)
    except OSError:
        return out
    for n in names:
        m = _RECUP_RE.match(n)
        if m and os.path.isdir(os.path.join(work, n)):
            out.append((int(m.group(1)), os.path.join(work, n)))
    return sorted(out)


def _carved_files(d: str) -> list[tuple[str, int, int]]:
    """(path, sector, mtime_ns) of the carved files in a recup_dir, in sector order."""
    out = []
    try:
        it = os.scandir(d)
    except OSError:
        return out
    with it:
        for e in it:
            p = parse_photorec_name(e.name)
            if p is None:
                continue
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                continue
            if e.is_file(follow_symlinks=False):
                out.append((e.path, p[0], st.st_mtime_ns))
    out.sort(key=lambda x: (x[1], x[0]))
    return out


def _log_info(work: str) -> dict:
    info = {}
    try:
        with open(os.path.join(work, "photorec.log"), encoding="utf-8", errors="replace") as f:
            t = f.read()
    except OSError:
        return info
    m = re.search(r"sector size=(\d+)", t)
    if m:
        info["sector_size"] = int(m.group(1))
    info["whole_disk"] = "Partition table type: None" in t
    info["killed"] = "has been killed" in t
    info["normal_exit"] = "PhotoRec exited normally" in t
    m = re.search(r"Cannot create file[^\n]*", t)
    if m:
        info["write_error"] = m.group(0)
    return info


def _stop(proc: subprocess.Popen, log) -> None:
    if proc.poll() is not None:
        return
    log(L("Stopping PhotoRec...", "PhotoRec durduruluyor..."))
    if os.name == "nt":
        # Windows has no SIGINT for a child without its own console group; PhotoRec keeps every file it
        # already wrote, and the half-written last one is re-checked against the image afterwards.
        proc.terminate()
        try:
            proc.wait(30)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        return
    for sig, wait in ((signal.SIGINT, STOP_GRACE_SECONDS), (signal.SIGTERM, 10.0)):
        try:
            proc.send_signal(sig)
        except OSError:
            return
        try:
            proc.wait(wait)
            return
        except subprocess.TimeoutExpired:
            continue
    proc.kill()
    proc.wait()


def _low_space(path: str, ratio: float) -> tuple[bool, int, int]:
    du = _disk_usage(path)
    return du.free < ratio * du.total, du.free, du.total


def _free_ranges(alloc: Ranges, total: int) -> list[tuple[int, int]]:
    """The parts of [0, total) the current file system does not use (complement of its allocated ranges)."""
    out, pos = [], 0
    for a, b in zip(alloc.starts, alloc.ends):
        if a > pos:
            out.append((pos, min(a, total)))
        pos = max(pos, b)
        if pos >= total:
            break
    if pos < total:
        out.append((pos, total))
    return [(a, b) for a, b in out if b > a]


def _set_size_sparse(f, size: int) -> None:
    if os.name == "nt":
        import ctypes
        import msvcrt
        from ctypes import wintypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.DeviceIoControl.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD,
                                        wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
                                        wintypes.LPVOID]
        k32.SetFilePointerEx.argtypes = [wintypes.HANDLE, ctypes.c_longlong, ctypes.POINTER(ctypes.c_longlong),
                                         wintypes.DWORD]
        k32.SetEndOfFile.argtypes = [wintypes.HANDLE]
        h = msvcrt.get_osfhandle(f.fileno())
        ret = wintypes.DWORD(0)
        k32.DeviceIoControl(h, 0x000900C4, None, 0, None, 0, ctypes.byref(ret), None)   # FSCTL_SET_SPARSE
        # NOT f.truncate(): on Windows that goes through _chsize, which writes every zero byte
        if not k32.SetFilePointerEx(h, size, None, 0) or not k32.SetEndOfFile(h):
            raise OSError(ctypes.get_last_error(), "SetEndOfFile failed")
        k32.SetFilePointerEx(h, 0, None, 0)
    else:
        f.truncate(size)


def _make_window(image: str, wimg: str, ws: int, we: int, parts) -> None:
    """A sparse file the size of [ws, we) of the image that holds only `parts` (the free areas)."""
    with open(image, "rb") as src, open(wimg, "w+b") as dst:
        _set_size_sparse(dst, we - ws)
        for a, b in parts:
            src.seek(a)
            dst.seek(a - ws)
            left = b - a
            while left:
                buf = src.read(min(left, 8 << 20))
                if not buf:
                    break
                dst.write(buf)
                left -= len(buf)


def parallel_units() -> int:
    """How many PhotoRec processes run at once: PhotoRec uses one core, so half the logical CPUs, at most 6."""
    return max(1, min(MAX_PARALLEL, (os.cpu_count() or 2) // 2))


class _Unit:
    """One PhotoRec run that carves the files starting in [a, b) of the image.

    PhotoRec reads a sparse copy of [a, b + OVERLAP) that holds only the free areas, so a file that starts near b is
    still carved whole. Several units run at the same time (PhotoRec itself uses one CPU core).
    """

    def __init__(self, uid, a, b, tries, skips, img_total, free_ranges, work_root, exe, carver, budget=None):
        self.a, self.b, self.tries, self.skips = a, b, tries, skips
        self.end = min(b + OVERLAP, img_total)
        self.parts = [(max(x, a), min(y, self.end)) for x, y in free_ranges if y > a and x < self.end]
        self.free = Ranges(self.parts)
        self.work = os.path.join(work_root, f"u{uid:05d}")
        self.exe, self.carver, self.budget = exe, carver, budget
        self.proc = None
        self.hi = a                # start of the highest file PhotoRec has made (its position)
        self.handled = 0
        self.seen = 0
        self.t_start = self.mark_t = 0.0
        self.mark_pos = a
        self.mark_seen = 0

    def image_bytes(self) -> int:
        return sum(y - x for x, y in self.parts)

    def entry(self) -> list:
        return [self.a, self.b, self.tries, self.skips]

    def start(self, image: str) -> None:
        shutil.rmtree(self.work, ignore_errors=True)
        os.makedirs(self.work)
        wimg = os.path.join(self.work, "window.img")
        _make_window(image, wimg, self.a, self.end, self.parts)
        cmd = photorec_command(self.exe, wimg, os.path.join(self.work, "recup_dir"))
        errf = open(os.path.join(self.work, "photorec.stderr"), "wb")
        try:
            self.proc = subprocess.Popen(cmd, cwd=self.work, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                         stderr=errf, env=_env())
        finally:
            errf.close()
        self.t_start = self.mark_t = time.time()

    def _abs(self, sector: int) -> int:
        return self.a + sector * (self.carver.sector_size or 512)

    def _handle(self, path: str, sector: int) -> None:
        off = self._abs(sector)
        self.hi = max(self.hi, off)
        self.handled += 1
        if off >= self.b or not self.free.contains(off):
            # starts in the overlap (the next unit carves it whole), or in a masked live area (zeros there
            # are not data: PhotoRec sometimes "finds" a file in them)
            try:
                os.remove(path)
            except OSError:
                pass
            return
        self.carver.base = self.a
        self.carver.process(path)

    def poll(self, now: float) -> str | None:
        """Hand settled files to the carver. Returns None while PhotoRec runs normally, "exit" when it has
        ended, "stall" when it hardly moves while still making files, "budget" when its time is up."""
        info = _log_info(self.work)
        if info.get("sector_size"):
            self.carver.sector_size = info["sector_size"]
        if self.proc.poll() is not None:
            return "exit"
        dirs = _recup_dirs(self.work)
        present = 0
        for i, (_n, d) in enumerate(dirs):
            files = _carved_files(d)
            if files:
                self.hi = max(self.hi, self._abs(files[-1][1]))
            if i == len(dirs) - 1 and files:
                newest = max(files, key=lambda x: x[2])
                highest = files[-1]
                ns = time.time_ns()
                keep = [f for f in files if f is newest or f is highest or ns - f[2] <= SETTLE_SECONDS * 1e9]
                present = len(keep)
                files = [f for f in files if f not in keep]
            for path, sector, _mt in files:
                self._handle(path, sector)
        self.seen = self.handled + present
        if self.hi >= self.mark_pos + STALL_BYTES:
            self.mark_pos, self.mark_t, self.mark_seen = self.hi, now, self.seen
        elif self.budget is None and now - self.mark_t > STALL_SECONDS and self.seen > self.mark_seen:
            return "stall"           # files keep coming but the position does not move: PhotoRec is stuck
        if self.budget is not None and now - self.t_start > self.budget:
            return "budget"
        if self.budget is None and now - self.t_start > UNIT_BUDGET:
            return "stall"
        return None

    def finish(self, log, interrupted: bool, record_partial: bool = True) -> dict:
        """Stop PhotoRec if needed and process what it left. Returns PhotoRec's log info."""
        if self.proc is not None and self.proc.poll() is None:
            _stop(self.proc, log)
        rc = self.proc.returncode if self.proc is not None else 0
        info = _log_info(self.work)
        if info.get("sector_size"):
            self.carver.sector_size = info["sector_size"]
        info["rc"] = rc
        interrupted = interrupted or rc != 0 or info.get("killed") or not info.get("normal_exit")
        info["interrupted"] = bool(interrupted)
        dirs = _recup_dirs(self.work)
        if interrupted and dirs:
            files = [f for _, d in dirs for f in _carved_files(d)]
            if files:
                last = max(files, key=lambda x: (x[2], x[1]))
                self.hi = max(self.hi, self._abs(last[1]))
                self.carver.base = self.a
                self.carver.drop_partial(last[0], record=record_partial)
        for _, d in dirs:
            for path, sector, _m in _carved_files(d):
                self._handle(path, sector)
        return info

    def save_log(self, out_dir: str) -> None:
        try:
            d = os.path.join(out_dir, LOG_DIR)
            os.makedirs(d, exist_ok=True)
            shutil.copyfile(os.path.join(self.work, "photorec.log"), os.path.join(d, f"{self.a:015d}.log"))
            shutil.copyfile(os.path.join(self.work, "photorec.log"), os.path.join(out_dir, LOG_COPY))
        except OSError:
            pass

    def cleanup(self) -> None:
        shutil.rmtree(self.work, ignore_errors=True)


def _load_state(st: dict, image: str, total: int) -> dict:
    """What is left to carve: `todo` [[a, b, tries, skips]...], `slow` (skipped stuck areas, tried last),
    `not_carved` (given up). An older state that counted whole windows is carried over."""
    if st.get("image") == image and st.get("version") == STATE_VERSION:
        for k in ("todo", "slow", "not_carved"):
            st.setdefault(k, [])
        return st
    start = 0
    if st.get("image") == image and st.get("window_size") and "next_window" in st:
        start = min(int(st["next_window"]) * int(st["window_size"]), total)
    todo = [[x, min(x + WINDOW, total), 0, 0] for x in range(start, total, WINDOW)]
    return dict(image=image, version=STATE_VERSION, unit_size=WINDOW, todo=todo, slow=[], not_carved=[])


def carve(case_dir: str, out_dir: str, photorec: str = "photorec", verbose=True, resume=True,
          min_free_ratio=0.05, manifest_dir: str | None = None) -> dict:
    """Run PhotoRec on the whole image of a case and keep only carved files not recovered by name.

    manifest_dir: where the VOLn_*.manifest.csv files of `extract` are (default: out_dir).
    Returns the summary (also written to OUT/CARVED.summary.json); `done` is False when the run was stopped.
    """
    log = (lambda *a: print(*a, file=sys.stderr)) if verbose else (lambda *a: None)
    out_dir = os.path.abspath(out_dir)
    spath = os.path.join(out_dir, SUMMARY)
    if resume:
        prev = _read_json(spath, None)
        if prev and prev.get("done"):
            prune_junk(out_dir, log)
            log(L(f"Carving was already done: {spath}", f"Kazıma daha önce tamamlanmış: {spath}"))
            return prev

    analysis = _read_json(os.path.join(case_dir, "analysis.json"), None)
    if not analysis or not analysis.get("image"):
        raise CarveError(L(f"Could not read {case_dir}/analysis.json; run 'scan' and 'analyze' first.",
                            f"{case_dir}/analysis.json okunamadı; önce 'scan' ve 'analyze' çalıştırın."))
    image = os.path.abspath(analysis["image"])
    if not os.path.exists(image):
        raise CarveError(L(f"Image not found: {image}", f"İmaj bulunamadı: {image}"))
    if _within(image, out_dir):
        raise CarveError(L("The output folder contains the image; choose another output folder.",
                            "Çıktı klasörü imajı içeriyor; başka bir çıktı klasörü seçin."))
    exe = _resolve_photorec(photorec)

    os.makedirs(out_dir, exist_ok=True)
    work = os.path.join(out_dir, WORK_DIR)
    lock = os.path.join(out_dir, LOCK)
    try:
        pid = int(open(lock).read().strip())
        if pid != os.getpid() and _pid_alive(pid):
            raise CarveError(L(f"Another carving run is already working in this output folder (pid {pid}).",
                                f"Bu çıktı klasöründe başka bir kazıma işlemi çalışıyor (pid {pid})."))
    except (OSError, ValueError):
        pass
    with open(lock, "w") as f:
        f.write(str(os.getpid()))

    warnings: list[str] = []
    t0 = time.time()
    carver = None
    summary: dict = {}
    alive: list[_Unit] = []
    try:
        if not resume:
            for p in (os.path.join(out_dir, CARVE_DIR),):
                shutil.rmtree(p, ignore_errors=True)
            for p in (os.path.join(out_dir, MANIFEST), spath, os.path.join(out_dir, STATE)):
                if os.path.exists(p):
                    os.remove(p)
        # leftovers of an interrupted run are unprocessed or partial: PhotoRec carves them again
        shutil.rmtree(work, ignore_errors=True)
        os.makedirs(work)

        ranges = {}
        for key, fname in (("claimed", "claimed_ranges.json"), ("alloc", "allocated_ranges.json")):
            data = _read_json(os.path.join(case_dir, fname), None)
            if data is None and key == "claimed":
                from .extract import claimed_ranges  # computed in memory; nothing is written to the case dir
                log(L("claimed_ranges.json missing; computing the data areas of the old records...",
                      "claimed_ranges.json yok; eski kayıtların veri alanları hesaplanıyor..."))
                data = claimed_ranges(case_dir)
            if data is None:
                warnings.append(L(f"{fname} not found: the new file system's space could not be filtered out (no NEW_FS).",
                                  f"{fname} bulunamadı: yeni dosya sisteminin alanı ayıklanamadı (NEW_FS yok)."))
                data = []
            ranges[key] = Ranges(data)
        if analysis.get("overwrite_map") == "unverified":
            warnings.append(L("The usage map of the new file system could not be read: NEW_FS filtering may be incomplete.",
                              "Yeni dosya sisteminin doluluk haritası okunamamıştı: NEW_FS ayıklaması eksik olabilir."))
        named = named_hashes(manifest_dir or out_dir)
        if not named:
            warnings.append(L("No manifest of files recovered by name (VOLn_*.manifest.csv) found: duplicates are "
                              "removed by hash only among the carved files.",
                              "İsimle kurtarılmış dosya manifest'i (VOLn_*.manifest.csv) bulunamadı: hash ile "
                              "tekrar ayıklaması sadece kazınan dosyalar arasında yapılacak."))
        for wmsg in warnings:
            log(L("WARNING: ", "UYARI: ") + wmsg)

        junk_removed = prune_junk(out_dir, log) if resume else 0
        carver = _Carver(out_dir, image, ranges["claimed"], ranges["alloc"], named, log)
        prior = carver.open_manifest(resume)
        if prior:
            log(L(f"Keeping {prior:,} rows from the earlier interrupted run; carving continues with the window it "
                  f"stopped in, and the same offsets are not written twice.",
                  f"Önceki yarım kalan çalışmadan {prior:,} satır korunuyor; kazıma durduğu pencereden devam ediyor, "
                  f"aynı ofsetler tekrar yazılmayacak."))
        version = photorec_version(exe, work)
        cmd = photorec_command(exe, image, os.path.join(work, "recup_dir"))
        summary = dict(image=image, photorec=exe, photorec_version=version, command=cmd,
                       command_line=" ".join(_q(c) for c in cmd), cwd=work,
                       offset_method=L("offset = sector × sector_size (partition_none: the partition starts at byte 0); "
                                       "each file's first bytes are checked against the image",
                                       "ofset = sektör × sektör_boyu (partition_none: bölüm 0. bayttan başlar); "
                                       "her dosyanın ilk baytları imajla karşılaştırılarak doğrulanır"))
        if junk_removed:
            summary["junk_removed"] = junk_removed

        low, free, total = _low_space(out_dir, min_free_ratio)
        if low:
            msg = L(f"WARNING: low space on the output disk ({free / 1e9:.1f} GB free / {total / 1e9:.1f} GB). "
                    f"Carving was not started; free up space and run again.",
                    f"UYARI: çıktı diskinde yer az ({free / 1e9:.1f} GB boş / {total / 1e9:.1f} GB). "
                    f"Kazıma başlatılmadı; yer açıp tekrar çalıştırın.")
            log(msg)
            warnings.append(msg)
            summary["stopped"] = "disk_full"
            return summary

        # Carve only where the CURRENT file system has nothing: its allocated space holds the live files,
        # already recovered with their names (found on a real 1 TB disk: PhotoRec spent hours re-carving
        # ISOs and archives there for nothing). The image is processed in windows; each window is a sparse
        # copy that holds only the free areas (allocated areas read as zeros).
        state_p = os.path.join(out_dir, STATE)
        img_total = max(os.path.getsize(image), 1)
        state = _load_state(_read_json(state_p, {}) if resume else {}, image, img_total)
        _write_json(state_p, state)
        free_ranges = _free_ranges(ranges["alloc"], img_total)
        summary["carved_bytes"] = sum(b - a for a, b in free_ranges)
        summary["skipped_live_bytes"] = img_total - summary["carved_bytes"]
        log(L(f"Carving the {summary['carved_bytes'] / 1e9:.1f} GB that the current file system does not use "
              f"(skipping {summary['skipped_live_bytes'] / 1e9:.1f} GB of live files, already recovered by name)",
              f"Mevcut dosya sisteminin kullanmadığı {summary['carved_bytes'] / 1e9:.1f} GB kazınıyor "
              f"(adıyla zaten kurtarılmış {summary['skipped_live_bytes'] / 1e9:.1f} GB canlı dosya atlanıyor)"))
        par = parallel_units()
        summary["parallel"] = par
        summary["command_line"] = " ".join(_q(c) for c in photorec_command(exe, "<window.img>", "<recup_dir>"))
        log(L(f"{par} PhotoRec processes run at the same time, each on its own part of the disk.",
              f"Aynı anda {par} PhotoRec çalışıyor, her biri diskin ayrı bir parçasında."))
        stopped, done, uid = None, False, 0

        def save():
            _write_json(state_p, state)

        def replace(lst, old, new):
            i = next(k for k, e in enumerate(lst) if e[:2] == old[:2])
            lst[i:i + 1] = new

        def gb(x):
            return f"{x / 1e9:.1f}"

        running = alive
        while True:
            slow_phase = not state["todo"]
            queue = state["todo"] if not slow_phase else state["slow"]
            busy = {(u.a, u.b) for u in running}
            waiting = sorted((e for e in queue if (e[0], e[1]) not in busy), key=lambda e: e[0])
            if not running and not waiting:
                done = True                 # running parts stay listed until they end, so this is the end
                break
            # start units while there are free slots and room on the output disk
            for e in waiting:
                if len(running) >= par:
                    break
                u = _Unit(uid, e[0], e[1], e[2], e[3] if len(e) > 3 else 0, img_total, free_ranges, work, exe,
                          carver, budget=SLOW_BUDGET if slow_phase else None)
                uid += 1
                if not u.parts:
                    queue.remove(e)
                    save()
                    continue
                low, free, total = _low_space(out_dir, min_free_ratio)
                need = u.image_bytes() + min(SPACE_MARGIN, u.image_bytes())    # its copy + room for what it finds
                if low or free < need + min_free_ratio * total:
                    if running:
                        break               # wait until a running part ends and its copy is deleted
                    stopped = "disk_full"
                    msg = L(f"WARNING: not enough free space for the next carving part ({free / 1e9:.1f} GB free). "
                            f"Free up space and run again: it continues where it stopped.",
                            f"UYARI: sıradaki kazıma parçası için yer yok ({free / 1e9:.1f} GB boş). Yer açıp "
                            f"tekrar çalıştırın: kaldığı yerden devam eder.")
                    log(msg)
                    warnings.append(msg)
                    break
                log(L(f"Part {gb(u.a)}-{gb(u.b)} GB started" + (" (slow area, last try)" if slow_phase else "")
                      + (" (restarted where it got stuck)" if u.tries else ""),
                      f"Parça {gb(u.a)}-{gb(u.b)} GB başladı" + (" (yavaş bölge, son deneme)" if slow_phase else "")
                      + (" (takıldığı yerden yeniden)" if u.tries else "")))
                u.start(image)
                running.append(u)
            if stopped:
                break
            time.sleep(POLL_SECONDS)
            now = time.time()
            low, free, total = _low_space(out_dir, min_free_ratio)
            if low:
                stopped = "disk_full"
                msg = L(f"WARNING: free space on the output disk fell below {100 * min_free_ratio:.0f}% "
                        f"({free / 1e9:.1f} GB free). PhotoRec was stopped; free up space and run again "
                        f"(it continues where it stopped, kept files stay).",
                        f"UYARI: çıktı diskinde boş yer %{100 * min_free_ratio:.0f}'in altına düştü "
                        f"({free / 1e9:.1f} GB boş). PhotoRec durduruldu; yer açıp tekrar çalıştırın "
                        f"(kaldığı yerden devam eder, saklanan dosyalar korunur).")
                log(msg)
                warnings.append(msg)
                break
            for u in list(running):
                why = u.poll(now)
                if why is None:
                    continue
                lst = state["slow"] if u.budget is not None else state["todo"]
                info = u.finish(log, interrupted=why != "exit", record_partial=False)
                running.remove(u)
                p = max(u.a, min(u.hi, u.b))
                if why == "exit" and not info["interrupted"]:
                    replace(lst, u.entry(), [])
                    u.save_log(out_dir)
                elif why == "exit":
                    if info.get("write_error"):
                        warnings.append(L("PhotoRec could not write a file: ", "PhotoRec dosya yazamadı: ")
                                        + info["write_error"])
                    if u.tries >= 3:
                        stopped = "failed"
                        warnings.append(L(f"PhotoRec ended unexpectedly (exit code {info['rc']}) several times "
                                          f"at {gb(p)} GB; run it again.",
                                          f"PhotoRec {gb(p)} GB civarında birkaç kez beklenmedik şekilde sonlandı "
                                          f"(çıkış kodu {info['rc']}); tekrar çalıştırın."))
                    else:
                        replace(lst, u.entry(), [[p, u.b, u.tries + 1, u.skips]])
                elif u.budget is not None:          # final try of a slow area: what is left is given up
                    rest = [[p, u.b]] if p < u.b else []
                    replace(lst, u.entry(), [])
                    state["not_carved"] += rest
                    log(L(f"Slow area {gb(u.a)}-{gb(u.b)} GB: time is up at {gb(p)} GB.",
                          f"Yavaş bölge {gb(u.a)}-{gb(u.b)} GB: süre {gb(p)} GB'ta doldu."))
                else:                               # stuck in the main pass
                    if p - u.a >= STALL_PROGRESS or not u.tries:
                        new = [[p, u.b, 1, u.skips if p - u.a < STALL_PROGRESS else 0]]
                        log(L(f"PhotoRec is stuck at {gb(p)} GB (part {gb(u.a)}-{gb(u.b)} GB); restarting it there.",
                              f"PhotoRec {gb(p)} GB'ta takıldı ({gb(u.a)}-{gb(u.b)} GB parçası); oradan yeniden "
                              f"başlatılıyor."))
                    else:
                        skip = min(SKIP_BYTES << u.skips, SKIP_MAX)
                        q = min(p + skip, u.b)
                        state["slow"].append([p, q, 0, 0])
                        new = [[q, u.b, 0, u.skips + 1]] if q < u.b else []
                        log(L(f"PhotoRec is stuck again at {gb(p)} GB; {gb(q - p)} GB there is left for the end.",
                              f"PhotoRec {gb(p)} GB'ta yine takıldı; oradaki {gb(q - p)} GB sona bırakıldı."))
                    replace(lst, u.entry(), new)
                u.cleanup()
                save()
            if stopped:
                break
            left = sum(e[1] - e[0] for e in state["todo"] + state["slow"])
            left -= sum(max(0, min(u.hi, u.b) - u.a) for u in running)
            c = carver.counts
            pos = img_total - max(left, 0)
            progress.update(done=pos, total=img_total,
                            detail=f"~{pos / 1e9:.1f} / {img_total / 1e9:.1f} GB  ·  " + L(
                                f"{len(running)} parallel  ·  found {sum(c.values()):,}  ·  kept {c['KEPT']:,}  ·  "
                                f"already recovered by name {c['DUP_NAMED'] + c['DUP_HASH']:,}",
                                f"{len(running)} paralel  ·  bulunan {sum(c.values()):,}  ·  "
                                f"saklanan {c['KEPT']:,}  ·  adıyla zaten kurtarılmış "
                                f"{c['DUP_NAMED'] + c['DUP_HASH']:,}"))
        for u in running:                           # stopped: keep what PhotoRec made, redo the rest next time
            u.finish(log, interrupted=True)
            u.cleanup()
        running.clear()
        save()
        if state["not_carved"]:
            n = sum(b - a for a, b in state["not_carved"])
            summary["not_carved"] = state["not_carved"]
            summary["not_carved_bytes"] = n
            warnings.append(L(f"{n / 1e9:.1f} GB in {len(state['not_carved'])} areas could not be carved: PhotoRec "
                              f"hardly moved there. The areas are listed in {SUMMARY} (not_carved).",
                              f"{len(state['not_carved'])} bölgede {n / 1e9:.1f} GB kazınamadı: PhotoRec orada "
                              f"neredeyse hiç ilerlemedi. Bölgeler {SUMMARY} içinde (not_carved)."))
        if stopped:
            done = False
        summary["stopped"] = stopped or ("" if done else "interrupted")
        summary["done"] = done
        shutil.rmtree(work, ignore_errors=True)
        return summary
    except KeyboardInterrupt:
        for u in alive:
            if u.proc is not None and u.proc.poll() is None:
                _stop(u.proc, log)
        summary["stopped"] = "interrupted"
        warnings.append(L("Stopped by the user; run the same command to continue.",
                          "Kullanıcı tarafından durduruldu; aynı komutla devam edilebilir."))
        raise
    finally:
        for u in alive:
            if u.proc is not None and u.proc.poll() is None:
                _stop(u.proc, log)
        if carver is not None:
            carver.close()
        if summary:
            summary.setdefault("done", False)
            summary["sector_size"] = carver.sector_size if carver else None
            summary["warnings"] = warnings
            summary["duration_s"] = round(time.time() - t0, 1)
            summary.update(_counts(os.path.join(out_dir, MANIFEST)))
            summary["out_dir"] = out_dir
            _write_json(spath, summary)
            if summary.get("done"):
                gb, dest = summary['bytes_kept'] / 1e9, os.path.join(out_dir, CARVE_DIR)
                log(L(f"Carving finished: {summary['counts']}  kept: {summary['kept_files']} files, {gb:.2f} GB -> {dest}",
                      f"Kazıma bitti: {summary['counts']}  saklanan: {summary['kept_files']} dosya, {gb:.2f} GB -> {dest}"))
            else:
                log(L("WARNING: carving was NOT COMPLETED (done: false). ", "UYARI: kazıma TAMAMLANMADI (done: false). ")
                    + " ".join(warnings[-1:]))
        try:
            os.remove(lock)
        except OSError:
            pass


def _counts(mpath: str) -> dict:
    rows = _read_manifest(mpath)
    counts = Counter(r["status"] for r in rows)
    kept = [r for r in rows if r["status"] == "KEPT"]
    by_ext = Counter(ext_dir(r["ext"]) for r in kept)
    return dict(counts={s: counts.get(s, 0) for s in STATUSES}, kept_files=len(kept),
                kept_by_ext=dict(sorted(by_ext.items(), key=lambda x: (-x[1], x[0]))),
                bytes_kept=sum(int(r["size"] or 0) for r in kept))


def _q(s: str) -> str:
    return s if re.fullmatch(r"[A-Za-z0-9_./,=:+\-]+", s) else "'" + s.replace("'", "'\\''") + "'"
