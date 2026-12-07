"""Read-only positional reads that behave the same on Linux, macOS and Windows.

Windows has no os.pread, and os.open() there defaults to TEXT mode (CRLF translation, stops at 0x1A),
which would silently corrupt every byte read from an image. Always open images through open_ro().
"""
from __future__ import annotations

import os

O_RO = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOINHERIT", 0)


def open_ro(path: str) -> int:
    """Open a file read-only, in binary mode. Never creates or truncates."""
    return os.open(path, O_RO)


def size_of(fd: int) -> int:
    return os.lseek(fd, 0, os.SEEK_END)


if hasattr(os, "pread"):
    def pread(fd: int, n: int, off: int) -> bytes:
        out = os.pread(fd, n, off)
        if len(out) == n or not out:
            return out
        parts = [out]
        got = len(out)
        while got < n:
            b = os.pread(fd, n - got, off + got)
            if not b:
                break
            parts.append(b)
            got += len(b)
        return b"".join(parts)
else:  # Windows: single-threaded use only (seek + read share the file position)
    def pread(fd: int, n: int, off: int) -> bytes:
        os.lseek(fd, off, os.SEEK_SET)
        parts = []
        got = 0
        while got < n:
            b = os.read(fd, n - got)
            if not b:
                break
            parts.append(b)
            got += len(b)
        return b"".join(parts)
