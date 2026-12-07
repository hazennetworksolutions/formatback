"""NVMe Sanitize from Windows: the drive erases ALL of its flash itself, including the spare area that writing
cannot reach (NIST SP 800-88 Rev. 2: Purge). EXPERIMENTAL until it has been run on real drives.

Two Windows calls, both documented by Microsoft:

  * IOCTL_STORAGE_QUERY_PROPERTY with StorageAdapterProtocolSpecificProperty, ProtocolTypeNvme,
    NVMeDataTypeIdentify, CNS 1: the 4 KiB Identify Controller data. SANICAP (bytes 328-331) says which Sanitize
    actions the drive supports: bit 0 Crypto Erase, bit 1 Block Erase, bit 2 Overwrite.
  * IOCTL_STORAGE_REINITIALIZE_MEDIA with STORAGE_REINITIALIZE_MEDIA { Version, Size, TimeoutInSeconds,
    SanitizeOption (SanitizeMethod:4 = 1 Block Erase / 2 Crypto Erase, DisallowUnrestrictedSanitizeExit:1) }:
    StorNVMe sends the Sanitize command and the call returns when the drive reports it finished.

The packing and parsing are plain functions on bytes so they are tested on any OS; the two Windows functions are
replaced by the demo backend.
"""
from __future__ import annotations

import struct

IOCTL_STORAGE_QUERY_PROPERTY = 0x002D1400
IOCTL_STORAGE_REINITIALIZE_MEDIA = 0x002D9640       # CTL_CODE(0x2D, 0x590, METHOD_BUFFERED, FILE_WRITE_ACCESS)
STORAGE_ADAPTER_PROTOCOL_SPECIFIC_PROPERTY = 49
PROPERTY_STANDARD_QUERY = 0
PROTOCOL_TYPE_NVME = 3
NVME_DATA_TYPE_IDENTIFY = 1
NVME_DATA_TYPE_LOG_PAGE = 2
NVME_IDENTIFY_CNS_CONTROLLER = 1
IDENTIFY_SIZE = 4096
LOG_HEALTH = 0x02                                    # SMART / Health Information, 512 bytes
LOG_SANITIZE = 0x81                                  # Sanitize Status, 512 bytes
SANITIZE_STATES = {0: "never", 1: "completed", 2: "in progress", 3: "failed", 4: "completed (no deallocate)"}
_PSD = struct.Struct("<10I")                          # STORAGE_PROTOCOL_SPECIFIC_DATA, 40 bytes
METHODS = {"block": 1, "crypto": 2}


def protocol_query(data_type: int, value: int, size: int, sub: int = 0) -> bytes:
    """STORAGE_PROPERTY_QUERY + STORAGE_PROTOCOL_SPECIFIC_DATA + room for the answer."""
    psd = _PSD.pack(PROTOCOL_TYPE_NVME, data_type, value, sub, _PSD.size, size, 0, 0, 0, 0)
    return struct.pack("<II", STORAGE_ADAPTER_PROTOCOL_SPECIFIC_PROPERTY, PROPERTY_STANDARD_QUERY) + psd + bytes(size)


def identify_query() -> bytes:
    return protocol_query(NVME_DATA_TYPE_IDENTIFY, NVME_IDENTIFY_CNS_CONTROLLER, IDENTIFY_SIZE)


def log_query(lid: int) -> bytes:
    return protocol_query(NVME_DATA_TYPE_LOG_PAGE, lid, 512)


def answer_data(out: bytes, need: int = 512) -> bytes:
    """STORAGE_PROTOCOL_DATA_DESCRIPTOR { Version, Size, STORAGE_PROTOCOL_SPECIFIC_DATA } + the data at
    ProtocolDataOffset (counted from the start of the protocol-specific data)."""
    if len(out) < 8 + _PSD.size:
        raise ValueError("answer too short")
    f = _PSD.unpack_from(out, 8)
    off, length = f[4], f[5]
    data = out[8 + off:8 + off + length]
    if off < _PSD.size or length < need or len(data) < need:
        raise ValueError("no data in the answer")
    return data


def parse_identify_answer(out: bytes) -> dict:
    return parse_identify(answer_data(out))


def parse_health(data: bytes) -> dict:
    """SMART / Health Information log (NVMe base spec, log page 02h)."""
    u = lambda a, b: int.from_bytes(data[a:b], "little")  # noqa: E731
    temp_k = u(1, 3)
    return dict(critical_warning=data[0], temperature=(temp_k - 273) if temp_k else None, available_spare=data[3],
                spare_threshold=data[4], percentage_used=data[5], data_written_bytes=u(48, 64) * 512_000,
                power_on_hours=u(128, 144), unsafe_shutdowns=u(144, 160), media_errors=u(160, 176),
                error_log_entries=u(176, 192))


def parse_sanitize_log(data: bytes) -> dict:
    """Sanitize Status log (log page 81h): SPROG (65535 = done), SSTAT bits 2:0 = result, bit 8 = Global Data
    Erased (nothing written since the last sanitize or manufacture)."""
    sprog = int.from_bytes(data[0:2], "little")
    sstat = int.from_bytes(data[2:4], "little")
    code = sstat & 7
    return dict(progress=sprog, code=code, state=SANITIZE_STATES.get(code, f"unknown ({code})"),
                ok=code in (1, 4), global_data_erased=bool(sstat >> 8 & 1),
                cdw10=int.from_bytes(data[4:8], "little"))


def parse_identify(data: bytes) -> dict:
    sanicap = int.from_bytes(data[328:332], "little")
    return dict(serial=data[4:24].decode("ascii", "replace").strip(),
                model=data[24:64].decode("ascii", "replace").strip(),
                firmware=data[64:72].decode("ascii", "replace").strip(),
                crypto=bool(sanicap & 1), block=bool(sanicap & 2), overwrite=bool(sanicap & 4))


def reinitialize_input(method: str, timeout: int) -> bytes:
    """STORAGE_REINITIALIZE_MEDIA (16 bytes). Unrestricted exit stays allowed: if the drive fails midway it can
    still be used again (and erased again)."""
    return struct.pack("<IIII", 16, 16, int(timeout), METHODS[method] & 0xF)


def best_method(caps: dict | None) -> str | None:
    """Crypto Erase is near-instant and covers everything when the drive encrypts internally; Block Erase is the
    choice when that is not offered."""
    if not caps:
        return None
    return "crypto" if caps.get("crypto") else "block" if caps.get("block") else None


# ------------------------------------------------------------------------------------------------- Windows only
def _open(number: int, write: bool):
    import ctypes
    from ctypes import wintypes as wt
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateFileW.restype = wt.HANDLE
    k.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, wt.LPVOID, wt.DWORD, wt.DWORD, wt.HANDLE]
    k.DeviceIoControl.argtypes = [wt.HANDLE, wt.DWORD, wt.LPVOID, wt.DWORD, wt.LPVOID, wt.DWORD,
                                  ctypes.POINTER(wt.DWORD), wt.LPVOID]
    k.CloseHandle.argtypes = [wt.HANDLE]
    access = 0x80000000 | (0x40000000 if write else 0)
    h = k.CreateFileW(rf"\\.\PhysicalDrive{int(number)}", access, 0x3, None, 3, 0, None)
    if h is None or h == wt.HANDLE(-1).value:
        raise OSError(ctypes.get_last_error(), f"PhysicalDrive{number} could not be opened")
    return k, h, ctypes, wt


def _query(number: int, q: bytes, what: str) -> bytes:
    k, h, ctypes, wt = _open(number, write=False)
    try:
        buf = ctypes.create_string_buffer(q, len(q))
        got = wt.DWORD()
        if not k.DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, buf, len(q), buf, len(q), ctypes.byref(got), None):
            raise OSError(ctypes.get_last_error(), f"NVMe {what} query failed")
        return buf.raw[:got.value]
    finally:
        k.CloseHandle(h)


def query_sanitize(number: int) -> dict:
    """The drive's Identify Controller data (model, serial, which Sanitize actions it supports)."""
    return parse_identify_answer(_query(number, identify_query(), "identify"))


def query_health(number: int) -> dict:
    """SMART / Health log, read-only (the same call Windows' own tools use)."""
    return parse_health(answer_data(_query(number, log_query(LOG_HEALTH), "health log")))


def query_sanitize_status(number: int) -> dict:
    """Sanitize Status log. Windows may not pass this log page through; callers treat an error as 'not
    available'."""
    return parse_sanitize_log(answer_data(_query(number, log_query(LOG_SANITIZE), "sanitize log")))


def sanitize(number: int, method: str, timeout: int = 3600) -> None:
    """Run Sanitize and return when the drive says it is done. Raises OSError when Windows or the drive refuses."""
    k, h, ctypes, wt = _open(number, write=True)
    try:
        data = reinitialize_input(method, timeout)
        buf = ctypes.create_string_buffer(data, len(data))
        got = wt.DWORD()
        if not k.DeviceIoControl(h, IOCTL_STORAGE_REINITIALIZE_MEDIA, buf, len(data), None, 0, ctypes.byref(got),
                                 None):
            raise OSError(ctypes.get_last_error(), "NVMe Sanitize was refused")
    finally:
        k.CloseHandle(h)
