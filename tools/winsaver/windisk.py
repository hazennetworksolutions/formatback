"""Windows disk access: READ-ONLY raw reader, disk listing, offline/read-only, SAN policy, automount.

Nothing in this module opens a disk with write access. Disk state changes (offline, read-only, SAN policy,
automount) go through PowerShell's Storage module / diskpart / mountvol and never touch the disk's data.
"""
from __future__ import annotations

import ctypes
import json
import mmap
import os
import subprocess
import tempfile

from .imager import ReadError

IS_WIN = os.name == "nt"
NO_WINDOW = 0x08000000 if IS_WIN else 0     # CREATE_NO_WINDOW: no console flashing from the app window

# ReadFile errors: media problems vs. "the device is gone / state unknown" (stop, do not mark bad)
BAD_CODES = {23: "CRC error", 27: "sector not found", 30: "read fault", 25: "seek error",
             1117: "I/O device error", 483: "hardware error"}


# =============================================================================================== raw reader
class WinDiskReader:
    """\\\\.\\PhysicalDriveN opened with GENERIC_READ only, unbuffered, page-aligned buffer."""

    GENERIC_READ = 0x80000000
    SHARE_RW = 0x1 | 0x2
    OPEN_EXISTING = 3
    NO_BUFFERING = 0x20000000
    IOCTL_DISK_GET_LENGTH_INFO = 0x0007405C
    IOCTL_DISK_GET_DRIVE_GEOMETRY_EX = 0x000700A0

    def __init__(self, number: int, max_io: int = 1 << 20):
        from ctypes import wintypes as wt
        self.wt = wt
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.CreateFileW.restype = wt.HANDLE
        k.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, wt.LPVOID, wt.DWORD, wt.DWORD, wt.HANDLE]
        k.ReadFile.argtypes = [wt.HANDLE, wt.LPVOID, wt.DWORD, ctypes.POINTER(wt.DWORD), wt.LPVOID]
        k.SetFilePointerEx.argtypes = [wt.HANDLE, ctypes.c_longlong, ctypes.POINTER(ctypes.c_longlong), wt.DWORD]
        k.DeviceIoControl.argtypes = [wt.HANDLE, wt.DWORD, wt.LPVOID, wt.DWORD, wt.LPVOID, wt.DWORD,
                                      ctypes.POINTER(wt.DWORD), wt.LPVOID]
        k.CloseHandle.argtypes = [wt.HANDLE]
        self.k = k
        self.path = rf"\\.\PhysicalDrive{int(number)}"
        h = k.CreateFileW(self.path, self.GENERIC_READ, self.SHARE_RW, None, self.OPEN_EXISTING,
                          self.NO_BUFFERING, None)
        if h is None or h == wt.HANDLE(-1).value:
            raise OSError(ctypes.get_last_error(), f"{self.path} could not be opened (running as administrator?)")
        self.h = h
        self.size = self._ioctl_u64(self.IOCTL_DISK_GET_LENGTH_INFO, 8, 0)
        self.sector_size = self._ioctl_u32(self.IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, 256, 20) or 512
        self.buf = mmap.mmap(-1, max_io)          # page aligned
        self.cbuf = (ctypes.c_char * max_io).from_buffer(self.buf)

    def _ioctl(self, code, outsize):
        out = ctypes.create_string_buffer(outsize)
        ret = self.wt.DWORD()
        if not self.k.DeviceIoControl(self.h, code, None, 0, out, outsize, ctypes.byref(ret), None):
            raise OSError(ctypes.get_last_error(), f"DeviceIoControl {code:#x}")
        return out.raw[:ret.value]

    def _ioctl_u64(self, code, outsize, off):
        return int.from_bytes(self._ioctl(code, outsize)[off:off + 8], "little")

    def _ioctl_u32(self, code, outsize, off):
        return int.from_bytes(self._ioctl(code, outsize)[off:off + 4], "little")

    def read(self, off: int, n: int) -> bytes:
        if off % self.sector_size or n % self.sector_size:
            raise ValueError("unaligned read")
        n = min(n, self.size - off, len(self.buf))
        if n <= 0:
            return b""
        if not self.k.SetFilePointerEx(self.h, off, None, 0):
            e = ctypes.get_last_error()
            raise ReadError("bad" if e in BAD_CODES else "gone", e, "seek failed")
        got = self.wt.DWORD()
        if not self.k.ReadFile(self.h, self.cbuf, n, ctypes.byref(got), None):
            e = ctypes.get_last_error()
            raise ReadError("bad" if e in BAD_CODES else "gone", e, BAD_CODES.get(e, "unknown error"))
        return bytes(self.buf[:got.value])

    def close(self):
        if getattr(self, "_closed", False):
            return
        self._closed = True
        try:
            self.cbuf = None
            self.buf.close()
        finally:
            self.k.CloseHandle(self.h)


# =============================================================================================== PowerShell
def ps(script: str, timeout: int = 120):
    """Run PowerShell, return parsed JSON of the script's output (script must end with ConvertTo-Json)."""
    full = "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; " + script
    r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                        "-Command", full], capture_output=True, timeout=timeout, creationflags=NO_WINDOW)
    out = r.stdout.decode("utf-8", "replace").strip()
    if r.returncode != 0:
        raise RuntimeError("PowerShell error: " + (r.stderr.decode("utf-8", "replace").strip() or out)[-1500:])
    if not out:
        return None
    return json.loads(out)


def _list(x):
    return [] if x is None else (x if isinstance(x, list) else [x])


def list_disks() -> list[dict]:
    """Every disk Windows sees, with what it is mounted as. Pure query."""
    js = ps(r"""
$pd = @{}; Get-PhysicalDisk | ForEach-Object { $pd[[string]$_.DeviceId] = $_ }
$out = foreach ($d in Get-Disk) {
  $p = $pd[[string]$d.Number]
  $parts = @(Get-Partition -DiskNumber $d.Number -ErrorAction SilentlyContinue)
  $letters = @($parts | Where-Object { $_.DriveLetter -and [int][char]$_.DriveLetter -ne 0 } | ForEach-Object { [string]$_.DriveLetter })
  $vols = foreach ($pt in $parts) { $v = $null; try { $v = $pt | Get-Volume -ErrorAction Stop } catch {}
     $l = ''; if ($pt.DriveLetter -and [int][char]$pt.DriveLetter -ne 0) { $l = [string]$pt.DriveLetter }
     if ($v) { [pscustomobject]@{ letter=$l; label=$v.FileSystemLabel; fs=$v.FileSystem;
               size=[int64]$v.Size; free=[int64]$v.SizeRemaining } } }
  [pscustomobject]@{
    number=[int]$d.Number; name=$d.FriendlyName; serial=([string]$d.SerialNumber).Trim();
    pserial=([string]$p.SerialNumber).Trim(); bus=[string]$d.BusType; media=[string]$p.MediaType;
    size=[int64]$d.Size; style=[string]$d.PartitionStyle; offline=[bool]$d.IsOffline;
    readonly=[bool]$d.IsReadOnly; boot=[bool]$d.IsBoot; system=[bool]$d.IsSystem;
    status=[string]$d.OperationalStatus; offline_reason=[string]$d.OfflineReason;
    location=[string]$d.Location; uniqueid=[string]$d.UniqueId; letters=$letters; volumes=@($vols);
    lsector=[int]$d.LogicalSectorSize; psector=[int]$d.PhysicalSectorSize; model=[string]$d.Model }
}
@($out) | ConvertTo-Json -Depth 5 -Compress
""")
    disks = _list(js)
    for d in disks:
        d["letters"] = [x.strip("\x00 ") for x in _list(d.get("letters")) if x and x.strip("\x00 ")]
        d["volumes"] = _list(d.get("volumes"))
        d["key"] = disk_key(d)
    return disks


def disk_key(d: dict) -> str:
    """Stable identity: serial (+ size). Disk NUMBERS change when disks are re-plugged."""
    ser = d.get("serial") or d.get("pserial") or d.get("uniqueid") or ""
    return f"{ser}|{d.get('size')}"


def disk_by_number(n: int) -> dict:
    for d in list_disks():
        if d["number"] == n:
            return d
    raise RuntimeError(f"Disk {n} not found.")


def set_offline_readonly(n: int) -> None:
    """Take a disk offline AND read-only (volumes are dismounted; Windows stops touching it)."""
    ps(f"Set-Disk -Number {int(n)} -IsOffline $true; 'null'")          # this is the part that matters
    try:
        ps(f"Set-Disk -Number {int(n)} -IsReadOnly $true; 'null'")
    except RuntimeError:
        pass


def switch_off_checked(n: int, serial: str, size: int) -> None:
    """Switch one of the person's own disks off for Windows before it is erased: checked again by serial and size
    in the same script, never the boot or system disk. Volumes are dismounted; the disk becomes offline+read-only."""
    ser = serial.replace("'", "")
    ps(f"""
$n = {int(n)}; $d = Get-Disk -Number $n
if ($d.IsBoot -or $d.IsSystem) {{ throw "Disk $n is a system disk. STOP." }}
if (([string]$d.SerialNumber).Trim() -ne '{ser}' -or [int64]$d.Size -ne {int(size)}) {{ throw "Disk $n is a different disk now. STOP." }}
Set-Disk -Number $n -IsOffline $true
'null'
""")
    try:
        ps(f"Set-Disk -Number {int(n)} -IsReadOnly $true; 'null'")
    except RuntimeError:
        pass
    d = next((x for x in list_disks() if x["number"] == int(n)), None)
    if d is None or not d["offline"]:
        raise RuntimeError(f"disk {n} is still online")


def give_back(n: int, serial: str, size: int, fmt: bool, label: str = "", letter: str | None = None) -> None:
    """Hand a disk back to Windows: online, writable, a drive letter. Checked again by serial + size inside the
    same script. fmt=True makes one NTFS partition, but ONLY on a disk that has no partition table at all (RAW,
    e.g. right after a secure erase); a disk with partitions only gets letters for its data partitions."""
    ser = serial.replace("'", "")
    lab = "".join(ch for ch in label if ch.isalnum() or ch in " -_")[:32] or "DISK"
    let = (letter or "").strip(":").upper()[:1]
    if let and not ("D" <= let <= "Z"):
        raise RuntimeError(f"bad drive letter {letter!r}")
    new_part = f"-DriveLetter '{let}'" if let else "-AssignDriveLetter"
    ps(f"""
$n = {int(n)}; $d = Get-Disk -Number $n
if ($d.IsBoot -or $d.IsSystem) {{ throw "Disk $n is a system disk. STOP." }}
if (([string]$d.SerialNumber).Trim() -ne '{ser}' -or [int64]$d.Size -ne {int(size)}) {{ throw "Disk $n is a different disk now. STOP." }}
if ($d.IsOffline) {{ Set-Disk -Number $n -IsOffline $false }}
if ($d.IsReadOnly) {{ Set-Disk -Number $n -IsReadOnly $false }}
$d = Get-Disk -Number $n
if (${'true' if fmt else 'false'} -and $d.PartitionStyle -eq 'RAW') {{
  Initialize-Disk -Number $n -PartitionStyle GPT
  New-Partition -DiskNumber $n -UseMaximumSize {new_part} | Format-Volume -FileSystem NTFS -NewFileSystemLabel '{lab}' -Confirm:$false | Out-Null
}} else {{
  $want = '{let}'
  Get-Partition -DiskNumber $n -ErrorAction SilentlyContinue | Where-Object {{
    -not ($_.DriveLetter -and [int][char]$_.DriveLetter -ne 0) -and -not $_.IsHidden -and $_.Size -gt 100MB -and
    @('Reserved','System','Recovery','Extended','Unknown') -notcontains [string]$_.Type }} | ForEach-Object {{
    if ($want) {{ Set-Partition -DiskNumber $n -PartitionNumber $_.PartitionNumber -NewDriveLetter $want; $want = '' }}
    else {{ Add-PartitionAccessPath -DiskNumber $n -PartitionNumber $_.PartitionNumber -AssignDriveLetter -ErrorAction SilentlyContinue }} }}
}}
'null'
""", timeout=300)


def letter_disk(letter: str) -> int:
    return int(ps(f"(Get-Partition -DriveLetter '{letter[0]}').DiskNumber | ConvertTo-Json"))


def path_disks(path: str) -> list[int]:
    """Physical disk numbers a folder lives on (a Storage Spaces volume is its own virtual disk)."""
    drive = os.path.splitdrive(os.path.abspath(path))[0]
    if len(drive) != 2 or drive[1] != ":":
        raise RuntimeError(f"The target must be under a drive letter (e.g. K:\\FormatBack): {path}")
    return [letter_disk(drive[0])]


# =============================================================================================== protection
def _diskpart(lines: list[str]) -> str:
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="ascii") as f:
        f.write("\n".join(lines) + "\n")
        p = f.name
    try:
        r = subprocess.run(["diskpart", "/s", p], capture_output=True, timeout=120, creationflags=NO_WINDOW)
        out = r.stdout.decode("cp857", "replace") + r.stderr.decode("cp857", "replace")
        if r.returncode != 0:
            raise RuntimeError("diskpart error:\n" + out[-1500:])
        return out
    finally:
        os.unlink(p)


def san_policy() -> str:
    out = _diskpart(["san"])
    for key in ("OfflineAll", "OfflineShared", "OnlineAll", "OfflineInternal"):
        if key.lower() in out.lower().replace(" ", ""):
            return key
    # localized output: look for the words
    return "Unknown"


def set_san_policy(policy: str) -> None:
    assert policy in ("OfflineAll", "OfflineShared", "OnlineAll", "OfflineInternal")
    _diskpart([f"san policy={policy}"])


def set_automount(enabled: bool) -> None:
    r = subprocess.run(["mountvol", "/E" if enabled else "/N"], capture_output=True, timeout=60,
                       creationflags=NO_WINDOW)
    if r.returncode != 0:
        raise RuntimeError("mountvol error: " + r.stdout.decode("cp857", "replace"))


def automount_enabled() -> bool | None:
    out = _diskpart(["automount"]).lower()
    if "disabled" in out or "devre d" in out:
        return False
    if "enabled" in out or "etkin" in out:
        return True
    return None


def free_letters() -> list[str]:
    """Drive letters nobody uses (D..Z), in order."""
    used = ctypes.windll.kernel32.GetLogicalDrives() if IS_WIN else 0
    return [c for i, c in enumerate("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
            if c >= "D" and not used >> i & 1 and not os.path.exists(f"{c}:\\")]


def free_letter() -> str:
    return next(c for c in "KLMNOPQRSTUVWXYZ" if not os.path.exists(f"{c}:\\"))


def target_dir(letter: str) -> str:
    return f"{letter}:\\FormatBack"


def free_bytes(path: str) -> int:
    import shutil
    drive = os.path.splitdrive(os.path.abspath(path))[0]
    return shutil.disk_usage(drive + "\\" if drive else path).free


def volume_used(path: str) -> int:
    import shutil
    drive = os.path.splitdrive(os.path.abspath(path))[0]
    du = shutil.disk_usage(drive + "\\" if drive else path)
    return du.total - du.free


def open_folder(path: str) -> None:
    subprocess.Popen(["explorer.exe", path], creationflags=NO_WINDOW)


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:  # noqa: BLE001
        return False


# =============================================================================================== SMART
def smart_info(n: int) -> dict:
    """Best effort: Windows reliability counters + raw ATA SMART attributes (not through most USB bridges)."""
    info: dict = {}
    try:
        info["reliability"] = ps(
            f"Get-Disk -Number {int(n)} | Get-StorageReliabilityCounter | Select-Object Temperature,PowerOnHours,"
            f"ReadErrorsTotal,ReadErrorsUncorrected,ReadErrorsCorrected,Wear | ConvertTo-Json -Compress")
    except Exception as e:  # noqa: BLE001
        info["reliability_error"] = str(e)[:300]
    try:
        js = ps(r"""
$r = @(Get-CimInstance -Namespace root\wmi -ClassName MSStorageDriver_FailurePredictData -ErrorAction Stop)
$s = @(Get-CimInstance -Namespace root\wmi -ClassName MSStorageDriver_FailurePredictStatus -ErrorAction SilentlyContinue)
@($r | ForEach-Object { $n=$_.InstanceName; $st = $s | Where-Object { $_.InstanceName -eq $n } | Select-Object -First 1
  [pscustomobject]@{ instance=$n; predict=[bool]$st.PredictFailure; data=[int[]]$_.VendorSpecific } }) | ConvertTo-Json -Depth 4 -Compress
""")
        info["smart_raw"] = _list(js)
    except Exception as e:  # noqa: BLE001
        info["smart_error"] = str(e)[:300]
    return info


def parse_smart(data: list[int]) -> dict[int, int]:
    """ATA SMART data block: 2-byte version, then 30 x 12-byte entries (id, flags(2), value, worst, raw(6), res)."""
    attrs = {}
    for i in range(30):
        o = 2 + i * 12
        if o + 12 > len(data):
            break
        aid = data[o]
        if aid == 0:
            continue
        attrs[aid] = int.from_bytes(bytes(data[o + 5:o + 11]), "little")
    return attrs
