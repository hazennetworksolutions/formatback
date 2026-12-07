"""SELECTED: only the personal files worth keeping, in one tidy folder, without using extra space.

Recovery output holds everything: Windows, programs, game assets, caches, browser junk, damaged copies, and the
same photo three times (live volume, an old volume, carving). This step picks

  * photos, videos, music/voice and documents,
  * that passed the integrity check (validation.csv: ok),
  * that are not in system/program/cache folders and are not tiny (icons, sounds of programs, textures),
  * once each (same SHA-256 = same file; the copy with a real name and date wins),

and puts a hard link to each into

    OUT/SELECTED/Photos/Camera/<year>/   Photos/Other/<year>/   (same for Video)
    OUT/SELECTED/Audio/<year>/   Documents/<year>/
    OUT/SELECTED/<kind>/Partial/<year>/   cut short (shows/plays up to the cut), or a JPEG whose damage starts
                                           well inside it (the top part shows); not when an intact copy of the
                                           same shot (EXIF date + camera) is already selected

Camera = taken with a phone/camera: a camera or phone-import folder in the path (DCIM, 1nnAPPLE, Camera,
WhatsApp…, "2020-01-13", "23.08.2020 iphone"), a phone file name (IMG_1234, VID_…, PXL_…), EXIF
Make/Model in a photo, or phone tags in a video (Apple/Android/Samsung, 3GP). Other = everything else
(downloads, album covers, game music videos…).
    OUT/SELECTED/LIST.csv          where each one came from

Hard links share the data with the recovered file: no extra space, nothing is changed or moved, and deleting
the folder deletes nothing else. Rebuilt from scratch on every run. The year is the photo's EXIF date when
there is one, else the file's own date, else "undated".
"""
from __future__ import annotations

import csv
import os
import re
import json
import shutil
import struct

from . import progress
from .i18n import L

ROOT = "SELECTED"
LIST = "LIST.csv"
KINDS = {
    "Photos": ({"jpg", "jpeg", "heic", "heif", "png", "tif", "tiff", "bmp", "gif", "cr2", "nef", "dng", "arw",
                  "webp"}, 50 << 10),
    "Video": ({"mp4", "mov", "m4v", "3gp", "3g2", "avi", "mkv", "wmv", "mts", "m2ts", "mpg", "mpeg", "vob", "flv"},
              200 << 10),
    "Audio": ({"mp3", "m4a", "aac", "wav", "amr", "3ga", "flac", "ogg", "opus", "wma"}, 300 << 10),
    "Documents": ({"doc", "docx", "xls", "xlsx", "ppt", "pptx", "pdf", "odt", "ods", "odp", "rtf", "pages", "numbers",
               "key"}, 4 << 10),
}
# Folder names (any level, case-insensitive) whose files are not personal.
JUNK_DIRS = {"windows", "program files", "program files (x86)", "programdata", "appdata", "$recycle.bin",
             "system volume information", "$windows.~bt", "$windows.~ws", "windows.old", "msocache", "recovery",
             "boot", "efi", "temp", "tmp", "cache", "caches", "cache2", "inetcache", "temporary internet files",
             "steamapps", "steam", "epic games", "riot games", "ubisoft game launcher", "origin games",
             "windowsapps", "winsxs", "system32", "syswow64", "drivers", "installer", "node_modules",
             "site-packages", "$extend", "thumbnails", ".thumbnails", "photorec", "testdisk-7.1", "testdisk-7.2"}
# Earlier recovery runs saved on the disk itself (recup_dir.N): only kept when no better copy exists (dedup).
_RECUP = re.compile(r"^recup_dir\.\d+$", re.I)
_VOL = re.compile(r"^(VOL\d+_(old|current))\.manifest\.csv$")
_YEAR = re.compile(rb"(19[89]\d|20[0-4]\d):[01]\d:[0-3]\d [0-2]\d:")


def _kind(ext: str):
    for k, (exts, _min) in KINDS.items():
        if ext in exts:
            return k
    return None


def _junk(rel: str) -> bool:
    return any(p.lower() in JUNK_DIRS for p in rel.replace("\\", "/").split("/")[:-1])


def _exif_year(path: str) -> str:
    """Year of DateTimeOriginal (or any EXIF date) in the first 64 KiB of a JPEG/HEIC/TIFF; "" if none."""
    try:
        with open(path, "rb") as f:
            head = f.read(65536)
    except OSError:
        return ""
    i = head.find(b"\x90\x03")            # DateTimeOriginal tag; the value is usually near the dates below
    m = _YEAR.search(head, max(0, i - 4096) if i >= 0 else 0) or _YEAR.search(head)
    return m.group(1).decode() if m else ""


_CAMERA_DIR = re.compile(r"^(dcim|\d{3}(apple|cloud|_?pana|canon|nikon|msdcf|media|_fuji|olymp|andro)|camera|"
                         r"kamera|camera roll|whatsapp (images|video)|screenshots|ekran görüntüleri)$", re.I)
# Folders a phone import or a person makes for phone pictures: "2020-01-13", "23.08.2020 iphone", "iPhone 7"…
_IMPORT_DIR = re.compile(r"^((19|20)\d\d[-_.](0[1-9]|1[0-2])[-_.](0[1-9]|[12]\d|3[01])|"
                         r"(0[1-9]|[12]\d|3[01])[-_.](0[1-9]|1[0-2])[-_.](19|20)\d\d)( .*)?$|"
                         r"(^|[^a-z])(iphone|ipad|android|galaxy|xiaomi|redmi|huawei)([^a-z]|$)", re.I)
# File names phones and cameras give: IMG_1234, IMG_E1234, VID_20190101_…, PXL_…, DSC_0001, 20190101_123456…
_CAMERA_NAME = re.compile(r"^(img|img_e|vid|mov|pxl|dsc|dscn|dscf|dji|gopr|whatsapp (image|video))[_ -]?\d|"
                          r"^(19|20)\d{6}_\d{6}|^p\d{7}\.", re.I)
# Tags a phone or camera writes into a video's moov; a downloaded/edited video rarely has them.
_VIDEO_TAGS = (b"com.apple.quicktime.make", b"com.apple.quicktime.model", b"\xa9mak", b"\xa9mod",
               b"com.android.version", b"com.android.manufacturer", b"\xa9xyz", b"com.samsung")


def _exif_make(head: bytes) -> str:
    """Make + Model from the EXIF IFD0 in the first bytes of a JPEG/HEIC (empty if none)."""
    i = head.find(b"Exif\x00\x00")
    if i < 0:
        return ""
    t = i + 6
    bo = head[t:t + 2]
    if bo not in (b"II", b"MM"):
        return ""
    e = "<" if bo == b"II" else ">"
    try:
        ifd = struct.unpack_from(e + "I", head, t + 4)[0]
        n = struct.unpack_from(e + "H", head, t + ifd)[0]
        out = []
        for k in range(min(n, 64)):
            tag, typ, cnt, val = struct.unpack_from(e + "HHII", head, t + ifd + 2 + 12 * k)
            if tag in (0x010F, 0x0110) and typ == 2 and 0 < cnt < 64:
                off = t + ifd + 2 + 12 * k + 8 if cnt <= 4 else t + val
                out.append(head[off:off + cnt].split(b"\x00")[0].decode("latin-1").strip())
        return " ".join(x for x in out if x)
    except (struct.error, IndexError):
        return ""


def _video_from_camera(path: str) -> bool:
    try:
        from .videofix import top_boxes
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            boxes = top_boxes(f, size)
            if boxes and boxes[0][0] == b"ftyp":
                f.seek(boxes[0][1] + 8)
                if f.read(3) in (b"3gp", b"3g2"):
                    return True                         # old phones
            for typ, pos, _hl, sz in boxes:
                if typ == b"moov" and sz <= (16 << 20):
                    f.seek(pos)
                    m = f.read(sz)
                    return any(t in m for t in _VIDEO_TAGS)
    except (OSError, struct.error, ValueError):
        pass
    return False


def _from_camera(kind: str, src: str, rel: str) -> bool:
    parts = rel.split("/")
    if parts[0] != "CARVED" and (any(_CAMERA_DIR.match(p) or _IMPORT_DIR.search(p) for p in parts[1:-1])
                                  or _CAMERA_NAME.match(parts[-1])):
        return True
    if kind == "Photos":
        try:
            with open(src, "rb") as f:
                return bool(_exif_make(f.read(65536)))
        except OSError:
            return False
    if kind == "Video":
        return _video_from_camera(src)
    return False


def _link(src: str, dst: str) -> str:
    try:
        os.link(src, dst)
        return "link"
    except OSError:
        shutil.copy2(src, dst)
        return "copy"


def _checks(out_dir: str) -> dict:
    res = {}
    vp = os.path.join(out_dir, "validation.csv")
    try:
        with open(vp, encoding="utf-8", errors="surrogateescape", newline="") as f:
            for r in csv.DictReader(f):
                res[r.get("path") or ""] = (r.get("check") or "", r.get("detail") or "")
    except OSError:
        pass
    return res


_PROBLEM_AT = re.compile(r"(?:offset|ofset) (\d+)")
_DATE = re.compile(rb"(19|20)\d\d:[01]\d:[0-3]\d [0-2]\d:[0-5]\d:[0-5]\d")
PARTIAL_MIN_TOP = 64 << 10      # a damaged photo is kept when at least this much (and 20 %) comes before the damage


def _late_problem(detail: str, size: int) -> bool:
    m = _PROBLEM_AT.search(detail)
    return bool(m) and int(m.group(1)) >= max(PARTIAL_MIN_TOP, size // 5)


def _photo_key(path: str) -> str:
    """EXIF date + camera of a photo ("" if none): the same shot in an intact and a damaged copy."""
    try:
        with open(path, "rb") as f:
            head = f.read(65536)
    except OSError:
        return ""
    m = _DATE.search(head)
    return (m.group(0).decode() + "|" + _exif_make(head)) if m else ""


def _has_moov(path: str) -> bool:
    try:
        from .videofix import top_boxes
        with open(path, "rb") as f:
            return any(b[0] == b"moov" for b in top_boxes(f, os.path.getsize(path)))
    except (OSError, struct.error):
        return False


def _rank(rel: str) -> tuple:
    """Lower is better: a live named file, then an old named one, then a recup_dir copy, then a carved one."""
    parts = rel.split("/")
    recup = any(_RECUP.match(p) for p in parts)
    if parts[0] == "CARVED":
        return (3, rel)
    return (2 if recup else 0 if parts[0].endswith("_current") else 1, rel)


def secim(out_dir: str, log=print) -> dict:
    out_dir = os.path.abspath(out_dir)
    checks = _checks(out_dir)
    if not checks:
        log(L("validation.csv not found: run the check first.", "validation.csv yok: önce denetimi çalıştırın."))
        return {}
    csv.field_size_limit(1 << 30)
    cands: dict[str, list] = {}            # sha256 (or path) -> [(rank, rel, kind, size, date)]
    skipped = {"junk": 0, "small": 0, "not_ok": 0}

    def consider(rel: str, ext: str, size: str, sha: str, date: str):
        kind = _kind(ext)
        if kind is None:
            return
        try:
            n = int(size)
        except ValueError:
            n = 0
        ck, detail = checks.get(rel, ("", ""))
        # cut short (plays/shows up to the cut), or a JPEG whose damage starts well inside it (top part shows)
        partial = ck == "truncated" or (ck == "corrupt" and ext in ("jpg", "jpeg") and _late_problem(detail, n))
        if ck != "ok" and not partial:
            skipped["not_ok"] += 1
            return
        if _junk(rel):
            skipped["junk"] += 1
            return
        if n < KINDS[kind][1]:
            skipped["small"] += 1
            return
        cands.setdefault(sha or rel, []).append(((partial,) + _rank(rel), rel, kind, n, date))

    for fn in sorted(os.listdir(out_dir)):
        m = _VOL.match(fn)
        if not m:
            continue
        with open(os.path.join(out_dir, fn), encoding="utf-8", errors="surrogateescape", newline="") as f:
            for r in csv.DictReader(f):
                if r.get("is_dir") == "1" or not r.get("path"):
                    continue
                rel = f"{m.group(1)}/{r['path']}"
                ext = os.path.splitext(r["path"])[1].lower().lstrip(".")
                date = (r.get("si_modified") or r.get("fn_modified") or "")[:4]
                consider(rel, ext, r.get("size") or "", r.get("sha256") or "", date)
    kp = os.path.join(out_dir, "CARVED.manifest.csv")
    if os.path.exists(kp):
        with open(kp, encoding="utf-8", errors="surrogateescape", newline="") as f:
            for r in csv.DictReader(f):
                if r.get("status") == "KEPT" and r.get("path"):
                    consider(r["path"], (r.get("ext") or "").lower(), r.get("size") or "", r.get("sha256") or "", "")

    root = os.path.join(out_dir, ROOT)
    if os.path.isdir(root):
        shutil.rmtree(root)                 # only links made by this function
    os.makedirs(root)
    counts, used, dups, total = {}, {}, 0, len(cands)
    # shots that have an intact copy: a damaged copy of the same photo (other bytes, same EXIF) is not kept
    intact_keys = set()
    if any(min(g)[0][0] and min(g)[2] == "Photos" for g in cands.values()):
        for g in cands.values():
            best = min(g)
            if not best[0][0] and best[2] == "Photos":
                k = _photo_key(os.path.join(out_dir, *best[1].split("/")))
                if k:
                    intact_keys.add(k)
    with open(os.path.join(root, LIST), "w", encoding="utf-8", newline="") as lf:
        w = csv.writer(lf)
        w.writerow(["file", "source", "year", "size", "same_file_also_in"])
        for n, (_key, group) in enumerate(sorted(cands.items(), key=lambda kv: min(kv[1])[1])):
            if n % 500 == 0:
                progress.update(done=n, total=max(total, 1),
                                detail=L(f"selecting personal files: {n:,} / {total:,}",
                                         f"kişisel dosyalar seçiliyor: {n:,} / {total:,}"))
            group.sort()
            pick = None
            for rk, rel, kind, size, date in group:          # best first; an unusable one gives way to the next
                partial = rk[0]
                src = os.path.join(out_dir, *rel.split("/"))
                if not os.path.isfile(src):
                    continue
                if partial and kind == "Photos" and _photo_key(src) in intact_keys:
                    skipped["partial_copy_of_intact"] = skipped.get("partial_copy_of_intact", 0) + 1
                    continue
                if partial and kind == "Video" and not _has_moov(src):
                    skipped["not_ok"] += 1        # no index: does not play (videofix handles those)
                    continue
                pick = (rk, rel, kind, size, date)
                break
            if pick is None:
                continue
            rk, rel, kind, size, date = pick
            partial = rk[0]
            src = os.path.join(out_dir, *rel.split("/"))
            dups += len(group) - 1
            year = ""
            if kind == "Photos":
                year = _exif_year(src)
            if not year:
                year = next((g[4] for g in [pick] + group if g[4][:2] in ("19", "20")), "")
            year = year if year and "1990" <= year <= "2030" else "undated"
            sub = kind
            if partial:
                sub = os.path.join(kind, "Partial")
                counts[f"{kind}_Partial"] = counts.get(f"{kind}_Partial", 0) + 1
            elif kind in ("Photos", "Video"):
                cam = _from_camera(kind, src, rel)
                sub = os.path.join(kind, "Camera" if cam else "Other")
                counts[f"{kind}_Camera" if cam else f"{kind}_Other"] = \
                    counts.get(f"{kind}_Camera" if cam else f"{kind}_Other", 0) + 1
            d = os.path.join(root, sub, year)
            if d not in used:
                os.makedirs(d, exist_ok=True)
                used[d] = set()
            name = os.path.basename(rel)
            stem, ext = os.path.splitext(name)
            cand, i = name, 1
            while cand.lower() in used[d]:
                i += 1
                cand = f"{stem}~{i}{ext}"
            used[d].add(cand.lower())
            dst = os.path.join(d, cand)
            _link(src, dst)
            others = [g[1] for g in group if g[1] != rel]
            w.writerow([os.path.relpath(dst, root).replace(os.sep, "/"), rel, year, size,
                        " | ".join(others[:3]) + (" …" if len(others) > 3 else "")])
            counts[kind] = counts.get(kind, 0) + 1
    summary = dict(counts, duplicates_skipped=dups, **skipped)
    with open(os.path.join(root, "summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=1)
    log(L(f"Personal files gathered in {root}: {counts}; same file skipped {dups:,} times; left out: "
          f"{skipped['junk']:,} in system/program folders, {skipped['small']:,} too small (icons, program sounds), "
          f"{skipped['not_ok']:,} damaged or unchecked",
          f"Kişisel dosyalar {root} içinde: {counts}; aynı dosyanın {dups:,} kopyası atlandı; alınmayanlar: "
          f"sistem/program klasörlerinde {skipped['junk']:,}, çok küçük (simge, program sesi) {skipped['small']:,}, "
          f"bozuk ya da denetlenemeyen {skipped['not_ok']:,}"))
    return summary
