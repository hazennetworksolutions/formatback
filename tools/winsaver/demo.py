"""Fake Windows disk backend for developing the app on any OS: four disks like a real PC, a "disk to recover"
backed by a test fixture image. Touches no real disk; everything lives in a temp folder."""
from __future__ import annotations

import copy
import os
import shutil
import tempfile
import time

from . import core
from . import windisk as W
from .imager import ReadError

ROOT = os.path.join(tempfile.gettempdir(), f"formatback-demo-{os.getpid()}")
FIXTURE = os.path.join(core.TOOLS, "tests", "fixtures", "windows_installed.img")
TB = 1_000_204_886_016


def _disk(number, name, serial, bus, size, letters=(), labels=(), boot=False):
    return dict(number=number, name=name, serial=serial, pserial=serial, bus=bus, media="", size=size, style="GPT",
                offline=False, readonly=False, boot=boot, system=boot, status="Online", offline_reason="",
                location="", uniqueid=serial, letters=list(letters), model=name, lsector=512, psector=4096,
                volumes=[dict(letter=l, label=lab, fs="NTFS", size=size // max(len(letters), 1), free=size // 2)
                         for l, lab in zip(letters, labels)])


class _State:
    def __init__(self):
        src_size = os.path.getsize(FIXTURE) if os.path.exists(FIXTURE) else 64 << 20
        self.disks = [
            _disk(0, "Demo SATA SSD 1TB", "DEMOSATA0001", "SATA", TB, ["E"], ["Local Disk"]),
            _disk(1, "Demo NVMe SSD 1TB", "0000_DEMO_0002", "NVMe", TB, ["C"], ["Windows"], boot=True),
            _disk(2, "Demo NVMe SSD 2 1TB", "0000_DEMO_0003", "NVMe", TB, ["D"], ["Local Disk"]),
            _disk(3, "Generic External (demo)", "DEMOUSB00004", "USB", src_size, ["F", "G"], ["Data 1", "Data 2"]),
        ]
        for d in self.disks[:3]:
            d["volumes"][0]["free"] = d["size"] - 200_000_000 if not d["boot"] else 400_000_000_000
        self.pooled = []
        self.san = "OnlineAll"
        self.automount = True


S: _State | None = None


def _list():
    out = copy.deepcopy(S.disks)
    for d in out:
        d["key"] = W.disk_key(d)
    return out


def _set_offline(n):
    for d in S.disks:
        if d["number"] == n:
            time.sleep(0.3)
            d["offline"] = d["readonly"] = True
            d["letters"] = []


def _ps(script: str, timeout: int = 120):
    time.sleep(0.6)
    if "Clear-Disk" in script and "New-StoragePool" not in script and "Initialize-Disk" not in script:
        import re
        nums = [int(x) for x in re.search(r"\$nums = @\(([\d,]+)\)", script).group(1).split(",")]
        for d in S.disks:
            if d["number"] in nums:
                if d["boot"]:
                    raise RuntimeError("Disk is a system disk. STOP.")
                d.update(letters=[], volumes=[], style="RAW")
        return None
    if "New-StoragePool" in script:
        import re
        nums = [int(x) for x in re.search(r"\$nums = @\(([\d,]+)\)", script).group(1).split(",")]
        letter = re.search(r"-DriveLetter '(\w)'", script).group(1)
        size = sum(d["size"] for d in S.disks if d["number"] in nums) - 2_000_000_000
        S.pooled = [d for d in S.disks if d["number"] in nums]
        S.disks = [d for d in S.disks if d["number"] not in nums]
        t = _disk(4, "FormatBackTarget", "", "Spaces", size, [letter], ["FORMATBACK"])
        t["uniqueid"] = "{demo-pool-0001}"
        S.disks.append(t)
        os.makedirs(os.path.join(ROOT, letter), exist_ok=True)
        return None
    if "Remove-StoragePool" in script and "Remove-VirtualDisk -FriendlyName" in script:
        if any(d["bus"] == "Spaces" for d in S.disks):         # the pool goes; its disks come back, switched off
            S.disks = [d for d in S.disks if d["bus"] != "Spaces"]
            for d in S.pooled:
                d.update(offline=True, readonly=True, letters=[], volumes=[], style="RAW")
            S.disks += S.pooled
            S.pooled = []
        return None
    if "Where-Object { ([string]$_.SerialNumber).Trim() -eq" in script and "Format-Volume" in script:
        import re
        ser = re.search(r"-eq '([^']*)'", script).group(1)
        d = next((x for x in S.disks if x["serial"] == ser), None)
        if d is None:
            raise RuntimeError(f"Serial {ser} not found")
        if d["boot"]:
            raise RuntimeError("System disk. STOP.")
        m = re.search(r"-DriveLetter '(\w)'", script)
        let = m.group(1) if m and m.group(1) else "H"
        d.update(offline=False, readonly=False, style="GPT", letters=[let],
                 volumes=[dict(letter=let, label="Local Disk", fs="NTFS", size=d["size"], free=d["size"] - 100_000_000)])
        return None
    if "Mount-DiskImage" in script:
        raise RuntimeError("The self-test needs real Windows (not available in demo mode).")
    return None


class FakeReader:
    def __init__(self, number):
        d = next(x for x in S.disks if x["number"] == number)
        self.f = open(FIXTURE, "rb")
        self.size = d["size"]
        self.sector_size = 512
        self.bad = set(range(20000, 20008))      # a few unreadable sectors, to show the CONTINUE question

    def read(self, off, n):
        time.sleep(0.04 * n / (1 << 20))
        if any(s in self.bad for s in range(off // 512, (off + n) // 512)):
            raise ReadError("bad", 23, "CRC")
        self.f.seek(off)
        return self.f.read(n)

    def close(self):
        self.f.close()


class _SlowFile:
    """A demo disk to erase: a copy of the fixture, a little slow so Stop can be pressed."""

    def __init__(self, number):
        from .eraser import FileDevice
        d = next(x for x in S.disks if x["number"] == number)
        path = os.path.join(ROOT, f"disk{number}.img")
        if not os.path.exists(path):
            if os.path.exists(FIXTURE) and os.path.getsize(FIXTURE) == d["size"]:
                shutil.copyfile(FIXTURE, path)
            else:
                with open(path, "wb") as f:
                    f.truncate(d["size"])
        self.dev = FileDevice(path)
        self.size, self.sector_size = self.dev.size, self.dev.sector_size
        self.disk = d

    def read(self, off, n):
        time.sleep(0.01 * n / (1 << 20))
        return self.dev.read(off, n)

    def write(self, off, data):
        time.sleep(0.02 * len(data) / (1 << 20))
        self.dev.write(off, data)
        if off == 0:                                    # the partition table is gone, as Windows would see it
            self.disk.update(style="RAW", volumes=[], letters=[])

    def close(self):
        self.dev.close()


def _set_writable(n, writable):
    for d in S.disks:
        if d["number"] == n:
            if d["boot"]:
                raise RuntimeError("demo: refusing to make the system disk writable")
            d["readonly"] = not writable


def _give_back(n, serial, size, fmt, label="", letter=None):
    for d in S.disks:
        if d["number"] == n:
            if d["boot"] or d["serial"] != serial or d["size"] != size:
                raise RuntimeError("demo: different disk / system disk. STOP.")
            time.sleep(0.3)
            d.update(offline=False, readonly=False)
            let = (letter or "G")[:1]
            if fmt and d["style"] in ("RAW", ""):
                d.update(style="GPT", volumes=[dict(letter="", label=label, fs="NTFS", size=size, free=size)])
            for v in d["volumes"][:1]:
                v["letter"] = v["letter"] or let
            d["letters"] = [v["letter"] for v in d["volumes"][:1] if v["letter"]]


def _switch_off_checked(n, serial, size):
    d = next(x for x in S.disks if x["number"] == n)
    if d["boot"] or d["serial"] != serial or d["size"] != size:
        raise RuntimeError("demo: different disk / system disk. STOP.")
    _set_offline(n)


def _query_sanitize(n):
    d = next(x for x in S.disks if x["number"] == n)
    if d["bus"] != "NVMe":
        raise OSError(1, "not an NVMe drive")
    return dict(model=d["name"], serial=d["serial"], firmware="DEMO", crypto=True, block=True, overwrite=False)


def _query_health(n):
    d = next(x for x in S.disks if x["number"] == n)
    if d["bus"] != "NVMe":
        raise OSError(1, "not an NVMe drive")
    return dict(critical_warning=0, temperature=41, available_spare=100, spare_threshold=10, percentage_used=3,
                data_written_bytes=12 * 10**12, power_on_hours=4321, unsafe_shutdowns=17, media_errors=0,
                error_log_entries=0)


def _query_sanitize_status(n):
    d = next(x for x in S.disks if x["number"] == n)
    if d["bus"] != "NVMe":
        raise OSError(1, "not an NVMe drive")
    return dict(progress=65535, code=1, state="completed", ok=True, global_data_erased=True, cdw10=0)


def _sanitize(n, method, timeout=0):
    """The demo drive 'erases itself': random bytes for Crypto Erase (old key gone), zeros for Block Erase."""
    d = next(x for x in S.disks if x["number"] == n)
    if d["boot"] or d["readonly"]:
        raise OSError(19, "demo: write protected")
    if os.environ.get("FORMATBACK_DEMO_SANITIZE_NOOP") == "1":   # a drive that says "done" and erased nothing
        return
    path = os.path.join(ROOT, f"disk{n}.img")
    if not os.path.exists(path):
        shutil.copyfile(FIXTURE, path)
    size = os.path.getsize(path)
    with open(path, "r+b") as f:
        for off in range(0, size, 1 << 20):
            f.write(os.urandom(min(1 << 20, size - off)) if method == "crypto" else bytes(min(1 << 20, size - off)))
    d.update(style="RAW", volumes=[], letters=[])


def install() -> None:
    global S
    S = _State()
    os.makedirs(ROOT, exist_ok=True)
    state_dir = os.path.join(ROOT, "state")
    if os.environ.get("FORMATBACK_DEMO_RESET", "1") == "1":
        shutil.rmtree(ROOT, ignore_errors=True)
        os.makedirs(ROOT, exist_ok=True)
    core.set_state_dir(state_dir)
    W.DEMO = True
    W.list_disks = _list
    W.set_offline_readonly = _set_offline
    W.give_back = _give_back
    W.switch_off_checked = _switch_off_checked
    W.san_policy = lambda: S.san
    W.set_san_policy = lambda p: setattr(S, "san", p)
    W.set_automount = lambda on: setattr(S, "automount", on)
    W.automount_enabled = lambda: S.automount
    W.is_admin = lambda: True
    W.ps = _ps
    W._diskpart = lambda lines: ""
    W.smart_info = lambda n: {}
    W.WinDiskReader = FakeReader
    W.free_letter = lambda: "K"
    W.free_letters = lambda: [c for c in "DGHIJLMNOPQRSTUVWXYZ"
                              if not any(c in d["letters"] for d in S.disks)]
    W.target_dir = lambda letter: os.path.join(ROOT, letter, "FormatBack")
    W.free_bytes = lambda p: 1_990_000_000_000 - _used(p)
    W.volume_used = _used
    W.path_disks = lambda p: [4]
    W.open_folder = lambda p: core.ui().say(f"(demo) open folder: {p}")
    from . import eraser as E
    E.open_writer = _SlowFile
    E.set_writable = _set_writable
    from . import nvme as N
    N.query_sanitize = _query_sanitize
    N.sanitize = _sanitize
    N.query_health = _query_health
    N.query_sanitize_status = _query_sanitize_status
    if os.environ.get("FORMATBACK_DEMO_NVME") == "1":          # the disk to erase is an NVMe drive (tests)
        S.disks[3].update(bus="NVMe", media="SSD", name="Demo NVMe on adapter")


def _used(p):
    total = 0
    for dp, _d, fs in os.walk(os.path.join(ROOT, "K")):
        for f in fs:
            try:
                total += os.path.getsize(os.path.join(dp, f))
            except OSError:
                pass
    return total
