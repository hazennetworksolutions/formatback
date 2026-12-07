"""Build the Windows download: FormatBack-<version>-windows.zip, with its own copy of Python.

Runs on any OS with Python 3.11+ and git:

    python3 tools/build_release.py [--python-zip FILE] [--out DIR]

Only files tracked by git are packed, so nothing private or generated can slip in. The official Windows
embeddable Python is downloaded from python.org (or taken from --python-zip) and checked against a pinned
SHA-256 before it is used.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import os
import subprocess
import sys
import urllib.request
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

PY_VERSION = "3.12.10"
PY_URL = f"https://www.python.org/ftp/python/{PY_VERSION}/python-{PY_VERSION}-embed-amd64.zip"
PY_SHA256 = "4acbed6dd1c744b0376e3b1cf57ce906f9dc9e95e68824584c8099a63025a3c3"
PY_TAG = "python312"

# What a user needs; everything else in the repository (tests, fixtures, the build script) stays out.
INCLUDE = ("LICENSE", "NOTICE", "README.md", "README.tr.md", "CHANGELOG.md", "SECURITY.md",
           "assets/", "tools/DESIGN.md", "tools/ntfsrecon/", "tools/winsaver/", "windows/")

# The embeddable Python ignores PYTHONPATH and reads its search path from this file (paths are relative to it).
PTH = f"{PY_TAG}.zip\r\n.\r\n..\\..\\tools\r\n"

STAMP = (2026, 1, 1, 0, 0, 0)       # fixed file times: the same sources give the same zip


def version() -> str:
    with open(os.path.join(ROOT, "tools", "winsaver", "__init__.py"), encoding="utf-8") as f:
        for line in f:
            if line.startswith("VERSION"):
                return line.split("=", 1)[1].strip().strip("\"'")
    raise SystemExit("VERSION not found in tools/winsaver/__init__.py")


def tracked_files() -> list[str]:
    out = subprocess.run(["git", "-C", ROOT, "ls-files", "-z"], capture_output=True, check=True).stdout
    files = [p for p in out.decode("utf-8").split("\0") if p]
    return sorted(p for p in files if any(p == i or (i.endswith("/") and p.startswith(i)) for i in INCLUDE))


def python_zip(path: str | None) -> bytes:
    if path:
        with open(path, "rb") as f:
            data = f.read()
    else:
        print(f"downloading {PY_URL}")
        with urllib.request.urlopen(PY_URL, timeout=120) as r:
            data = r.read()
    got = hashlib.sha256(data).hexdigest()
    if got != PY_SHA256:
        raise SystemExit(f"Python package checksum mismatch: {got} (expected {PY_SHA256})")
    return data


def add(z: zipfile.ZipFile, name: str, data: bytes) -> None:
    info = zipfile.ZipInfo(name, STAMP)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o644 << 16
    z.writestr(info, data)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--python-zip", help="a local copy of the embeddable Python zip (checked like a download)")
    ap.add_argument("--out", default=os.path.join(ROOT, "dist"), help="output folder (default: dist/)")
    a = ap.parse_args()

    ver = version()
    top = f"FormatBack-{ver}"
    files = tracked_files()
    if not any(f == "windows/FormatBack.bat" for f in files):
        raise SystemExit("windows/FormatBack.bat is not tracked by git; run this from the repository")
    py = zipfile.ZipFile(io.BytesIO(python_zip(a.python_zip)))

    os.makedirs(a.out, exist_ok=True)
    dest = os.path.join(a.out, f"{top}-windows.zip")
    with zipfile.ZipFile(dest + ".part", "w") as z:
        for rel in files:
            with open(os.path.join(ROOT, rel), "rb") as f:
                add(z, f"{top}/{rel}", f.read())
        for n in sorted(py.namelist()):
            if n.endswith("/"):
                continue
            data = PTH.encode("ascii") if n == f"{PY_TAG}._pth" else py.read(n)
            add(z, f"{top}/windows/python/{n}", data)
    os.replace(dest + ".part", dest)

    with open(dest, "rb") as f:
        digest = hashlib.sha256(f.read()).hexdigest()
    print(f"{dest}\n  {len(files)} FormatBack files + Python {PY_VERSION}, {os.path.getsize(dest) / 1e6:.1f} MB"
          f"\n  sha256 {digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
