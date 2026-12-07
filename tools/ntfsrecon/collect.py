"""Gather every recovered file of some types (default: JPEG) in one folder, sorted by trust, without using
extra space: on NTFS/ext4 each entry is a hard link to the recovered file (falls back to a copy).

    OUT/JPG/<good|check|damaged>/<old|current>/<YYYY-MM-DD>_<name>     files recovered with their name
    OUT/JPG/carved/<name>                                              files found by content (CARVED)
    OUT/JPG/LIST.csv                                                   where each one came from

Rebuilt from scratch on every run (it only ever contains links). Never touches the recovered files.
"""
from __future__ import annotations

import csv
import os
import re
import shutil

from .i18n import L

GOOD = {"OK"}
CHECK = {"SUSPECT", "BAD_SIGNATURE", "UNVERIFIED", "ENCRYPTED"}
_VOL = re.compile(r"^(VOL\d+_(old|current))\.manifest\.csv$")


def _names():
    # folder names are the same in every language: programs and people look for them
    return dict(root="JPG", good="good", check="check", damaged="damaged", old="old", current="current",
                carved="carved", list="LIST.csv")


def _link(src: str, dst: str) -> str:
    try:
        os.link(src, dst)
        return "link"
    except OSError:
        shutil.copy2(src, dst)
        return "copy"


def _unique(d: str, name: str, used: set) -> str:
    stem, ext = os.path.splitext(name)
    cand, i = name, 1
    while cand.lower() in used:
        i += 1
        cand = f"{stem}~{i}{ext}"
    used.add(cand.lower())
    return os.path.join(d, cand)


def collect(out_dir: str, exts=("jpg", "jpeg"), log=print) -> dict:
    n = _names()
    exts = {e.lower().lstrip(".") for e in exts}
    root = os.path.join(out_dir, n["root"])
    if os.path.isdir(root):
        shutil.rmtree(root)                  # only links / copies made by this function
    os.makedirs(root)
    used: dict[str, set] = {}
    counts: dict[str, int] = {}
    csv.field_size_limit(1 << 30)
    with open(os.path.join(root, n["list"]), "w", newline="", encoding="utf-8") as lf:
        w = csv.writer(lf)
        w.writerow(["file", "source", "status", "modified", "created", "how"])

        def put(sub: str, src: str, name: str, status: str, mod: str, cre: str):
            d = os.path.join(root, sub)
            if d not in used:
                os.makedirs(d, exist_ok=True)
                used[d] = set()
            dst = _unique(d, name, used[d])
            how = _link(src, dst)
            w.writerow([os.path.relpath(dst, root).replace(os.sep, "/"),
                        os.path.relpath(src, out_dir).replace(os.sep, "/"), status, mod, cre, how])
            counts[sub] = counts.get(sub, 0) + 1

        for fn in sorted(os.listdir(out_dir)):
            m = _VOL.match(fn)
            if not m:
                continue
            tag, kind = m.group(1), m.group(2)
            with open(os.path.join(out_dir, fn), encoding="utf-8", newline="") as f:
                for r in csv.DictReader(f):
                    if r.get("is_dir") == "1" or not r.get("path"):
                        continue
                    if os.path.splitext(r["path"])[1].lower().lstrip(".") not in exts:
                        continue
                    src = os.path.join(out_dir, tag, *r["path"].split("/"))
                    if not os.path.isfile(src):
                        continue
                    st = r.get("status") or ""
                    trust = n["good"] if st in GOOD else n["check"] if st in CHECK else n["damaged"]
                    mod = (r.get("si_modified") or r.get("fn_modified") or "")[:10]
                    name = f"{mod or "undated"}_{os.path.basename(r['path'])}"
                    put(os.path.join(trust, n["old"] if kind == "old" else n["current"]), src, name, st, mod,
                        (r.get("si_created") or "")[:10])
        kp = os.path.join(out_dir, "CARVED.manifest.csv")
        if os.path.exists(kp):
            with open(kp, encoding="utf-8", newline="") as f:
                for r in csv.DictReader(f):
                    if r.get("status") != "KEPT" or not r.get("path"):
                        continue
                    if (r.get("ext") or "").lower() not in exts:
                        continue
                    src = os.path.join(out_dir, *r["path"].split("/"))
                    if os.path.isfile(src):
                        put(n["carved"], src, os.path.basename(src), "KEPT", "", "")
    total = sum(counts.values())
    log(L(f"{total:,} {'/'.join(sorted(exts))} files gathered in {root} {counts}",
          f"{total:,} {'/'.join(sorted(exts))} dosyası {root} içinde toplandı {counts}"))
    return counts
