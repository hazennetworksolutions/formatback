"""LZNT1 decompression (NTFS compressed attributes). Reference: [MS-XCA] 2.5."""
from __future__ import annotations

CHUNK = 4096


def _chunk(data: bytes, start: int, end: int, out: bytearray) -> None:
    base = len(out)
    i = start
    while i < end:
        flags = data[i]
        i += 1
        for bit in range(8):
            if i >= end:
                return
            if not flags & (1 << bit):
                out.append(data[i])
                i += 1
                continue
            if i + 2 > end:
                raise ValueError("truncated LZNT1 token")
            tok = data[i] | (data[i + 1] << 8)
            i += 2
            pos = len(out) - base
            if pos == 0:
                raise ValueError("back-reference at chunk start")
            shift = 0
            p = pos - 1
            while p >= 0x10:
                shift += 1
                p >>= 1
            length = (tok & (0x0FFF >> shift)) + 3
            disp = (tok >> (12 - shift)) + 1
            if disp > pos:
                raise ValueError("back-reference before chunk start")
            src = len(out) - disp
            for k in range(length):  # may overlap: byte-by-byte copy
                out.append(out[src + k])


def decompress(data: bytes, out_size: int) -> bytes:
    """Decompress one compression unit. Missing tail (data shorter than needed) is zero-filled."""
    out = bytearray()
    i = 0
    while i + 2 <= len(data) and len(out) < out_size:
        hdr = data[i] | (data[i + 1] << 8)
        if hdr == 0:
            break
        if hdr & 0x7000 != 0x3000:   # [MS-XCA] 2.5: chunk signature bits 12-14 are always 0b011
            raise ValueError(f"bad chunk signature 0x{hdr:04X}")
        size = (hdr & 0x0FFF) + 1
        i += 2
        if i + size > len(data):
            raise ValueError("truncated LZNT1 chunk")
        if hdr & 0x8000:
            before = len(out)
            _chunk(data, i, i + size, out)
            if len(out) - before > CHUNK:
                raise ValueError("chunk expands beyond 4096 bytes")
            # A compressed chunk shorter than 4096 that is not the last one is zero-padded.
            if len(out) - before < CHUNK and len(out) < out_size:
                out.extend(b"\0" * (CHUNK - (len(out) - before)))
        else:
            out.extend(data[i:i + size])
        i += size
    if len(out) < out_size:
        out.extend(b"\0" * (out_size - len(out)))
    return bytes(out[:out_size])
