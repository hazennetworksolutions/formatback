"""Apply the current trust rules to an already extracted OUT folder, without writing any file again.

Rules (found on a real disk):
- a file whose MFT fragment's volume start was guessed (note `geometry_unconfirmed`) is never OK, even when its
  first bytes look like the right file type: hundreds of thousands of such records matched no candidate volume start at all,
  yet a small fraction (under 1 %) of them carried a valid signature by chance. -> SUSPECT.
- zero clusters only mean "wiped" for OLD files. A live file of the current volume whose only notes are
  zero_clusters/all_zero (ISO images, game data) -> OK.
Idempotent.
"""
from __future__ import annotations

import csv
import json
import os

from . import validate as V
from .extract import FIELDS


def _rewrite_csv(path: str, fields: list[str], rows: list[dict]) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    os.replace(tmp, path)


def _zero_ratio(notes: list[str]) -> tuple[int, int]:
    for x in notes:
        if x.startswith("zero_clusters:"):
            try:
                z, full = x.split(":", 1)[1].split("/")
                return int(z), int(full)
            except ValueError:
                pass
        if x == "all_zero":
            return 1 << 30, 1 << 30
    return 0, 0


def restatus(out_dir: str, log=print) -> dict:
    csv.field_size_limit(1 << 30)
    changed: dict[str, int] = {}
    moved: dict[str, str] = {}                   # "tag/path" -> new status
    summary_p = os.path.join(out_dir, "summary.json")
    try:
        with open(summary_p, encoding="utf-8") as f:
            summary = json.load(f)
    except (OSError, ValueError):
        summary = None
    for tag, mpath in V.manifests(out_dir):
        V._repair_tail(mpath)
        with open(mpath, encoding="utf-8", newline="") as f:
            rows = list(csv.DictReader(f))
        n = 0
        delta: dict[str, int] = {}
        bytes_ok = 0
        current = tag.endswith("_current")
        for r in rows:
            notes = [x for x in (r.get("notes") or "").split(";") if x]
            st, size = r.get("status"), int(r.get("size") or 0)
            new = None
            if st == "OK" and "geometry_unconfirmed" in notes:
                new = "SUSPECT"
                bytes_ok -= size
            elif current and st in ("SUSPECT", "ZEROED") and notes and \
                    all(x == "all_zero" or x.startswith("zero_clusters:") for x in notes):
                # a live file of the current volume: its zero areas are its content (ISO, game data) ...
                z, full = _zero_ratio(notes)
                if full >= 256 and z * 2 > full:
                    # ... but a MOSTLY empty one (unfinished preallocated download) is flagged, not OK
                    r["notes"] = f"mostly_empty:{z * 100 // full}%"
                    if st != "SUSPECT":
                        new = "SUSPECT"
                    else:
                        n += 1
                        moved[f"{tag}/{r.get('path')}"] = "SUSPECT"
                else:
                    new = "OK"
                    bytes_ok += size
                    r["notes"] = ""
            if new:
                delta[st] = delta.get(st, 0) - 1
                delta[new] = delta.get(new, 0) + 1
                r["status"] = new
                n += 1
                moved[f"{tag}/{r.get('path')}"] = new
        if n:
            _rewrite_csv(mpath, FIELDS, rows)
            changed[tag] = n
            if summary and isinstance(summary.get(tag), dict):
                s = summary[tag]
                for k, dv in delta.items():
                    s[k] = max(0, int(s.get(k, 0)) + dv)
                s["bytes_ok"] = max(0, int(s.get("bytes_ok", 0)) + bytes_ok)
    if changed and summary is not None:
        with open(summary_p + ".tmp", "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=1)
        os.replace(summary_p + ".tmp", summary_p)
    vpath = os.path.join(out_dir, "validation.csv")
    if moved and os.path.exists(vpath):
        V._repair_tail(vpath)
        with open(vpath, encoding="utf-8", newline="") as f:
            vrows = list(csv.DictReader(f))
        for r in vrows:
            if r.get("source") == "named" and r.get("path") in moved:
                r["manifest_status"] = moved[r["path"]]
        _rewrite_csv(vpath, V.VFIELDS, vrows)
        V.summarize(out_dir)
    if changed:
        log(f"restatus: {sum(changed.values())} statuses updated to the current rules {changed}")
    return changed
