"""Find the volume start of OLD MFT fragments whose geometry analyze could only guess, using carved files.

Found on a real disk: hundreds of thousands of old records sat in fragments with no boot sector, no surviving
$MFT record 0 and almost no INDX evidence; their volume had started where today's EFI partition is (the disk
had been repartitioned). PhotoRec, however, finds the surviving files by content, with their exact offset and
size. A carved file and an old record with the same type and the same size are very likely the same file, so
    volume_start = carved_offset - first_LCN * cluster_size.
When many pairs of one fragment agree on one (start, cluster) and clearly beat every other candidate, that
geometry is written to CASE/geometry_overrides.json; analyze then uses it (source "carved").
"""
from __future__ import annotations

import csv
import json
import os
from collections import Counter, defaultdict

import time

from . import ntfs, progress
from .i18n import L
from .scan import open_case

OVERRIDES = "geometry_overrides.json"
CLUSTERS = [512 << i for i in range(8)]
MIN_VOTES = 8          # agreeing pairs needed
MIN_LEAD = 4           # ... and this many times the runner-up
EXT = {"jpeg": "jpg", "jpe": "jpg", "tif": "tiff", "htm": "html", "mpeg": "mpg"}


def _norm(e: str) -> str:
    e = (e or "").lower().lstrip(".")
    return EXT.get(e, e)


def load_overrides(case_dir: str) -> dict[int, tuple[int, int]]:
    try:
        with open(os.path.join(case_dir, OVERRIDES), encoding="utf-8") as f:
            raw = json.load(f).get("fragments", {})
    except (OSError, ValueError):
        return {}
    return {int(k): (int(v["start"]), int(v["cluster"])) for k, v in raw.items()}


def carved_index(out_dir: str) -> dict[tuple[str, int], list[int]]:
    idx: dict[tuple[str, int], list[int]] = defaultdict(list)
    p = os.path.join(out_dir, "CARVED.manifest.csv")
    if not os.path.exists(p):
        return idx
    csv.field_size_limit(1 << 30)
    with open(p, encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            try:
                size, off = int(r.get("size") or 0), int(r.get("offset") or -1)
            except ValueError:
                continue
            if size >= 4096 and off >= 0:
                idx[(_norm(r.get("ext") or ""), size)].append(off)
    return idx


def _vote_record(rec, carved: dict, image_size: int, votes: Counter) -> bool:
    fns = [x for x in rec.file_names() if x.namespace != ntfs.NS_DOS] or rec.file_names()
    data = [x for x in rec.find(ntfs.ATTR_DATA, "") if not x.resident and x.start_vcn == 0]
    if not fns or not data:
        return False
    run = next((r for r in data[0].runs if r.lcn is not None and r.vcn == 0), None)
    k = (_norm(os.path.splitext(fns[0].name)[1]), data[0].real_size)
    if run is None or k not in carved or len(carved[k]) > 5:
        return False                     # unknown, or a size shared by too many carved files: no information
    for co in carved[k]:
        for C in CLUSTERS:
            S = co - run.lcn * C
            if 0 <= S < image_size and S % 512 == 0:
                votes[(S, C)] += 1
    return True


def vote_fragments(db, keys: set, carved: dict, image_size: int, log=None) -> dict:
    """ONE pass over all MFT records (a 1 TB disk has ~1 million): votes per wanted fragment key."""
    out = {k: [Counter(), 0] for k in keys}
    total = db.execute("SELECT COUNT(*) FROM records").fetchone()[0] or 1
    n = 0
    t = time.time()
    for off, size, recno, raw in db.execute("SELECT off, size, recno, raw FROM records"):
        n += 1
        if recno is not None:
            slot = out.get(off - recno * size)
            if slot is not None:
                rec = ntfs.parse_mft_record(raw, off)
                if rec is not None and _vote_record(rec, carved, image_size, slot[0]):
                    slot[1] += 1
        if log and time.time() - t > 15:
            t = time.time()
            log(L(f"  matching carved files with old records: {n * 100 // total}%",
                  f"  kazınan dosyalar eski kayıtlarla eşleştiriliyor: %{n * 100 // total}"))
            progress.update(done=n, total=total, detail=L("matching carved files with old records",
                                                          "kazınan dosyalar eski kayıtlarla eşleştiriliyor"))
    return out


def regeom(case_dir: str, out_dir: str, log=print) -> dict:
    """Compute overrides for unconfirmed old fragments. Returns {key: {...}} of the accepted ones; writes
    CASE/geometry_overrides.json only when that set changed."""
    with open(os.path.join(case_dir, "analysis.json"), encoding="utf-8") as f:
        a = json.load(f)
    carved = carved_index(out_dir)
    if not carved:
        return {}
    frs = [fr for v in a["volumes"] if v.get("role") == "old" for fr in v.get("fragments", [])
           if fr.get("source") in ("range", "sole", "carved")]
    if not frs:
        return {}
    log(L(f"Looking for the real start of {len(frs)} old MFT fragment(s) with {len(carved):,} carved files...",
          f"{len(frs)} eski MFT parçasının gerçek başlangıcı {len(carved):,} kazınan dosyayla aranıyor..."))
    db = open_case(case_dir)
    accepted: dict[str, dict] = {}
    try:
        res = vote_fragments(db, {fr["key"] for fr in frs}, carved, a["image_size"], log)
        for fr in frs:
            votes, matched = res[fr["key"]]
            top = votes.most_common(2)
            if not top:
                continue
            (S, C), n = top[0]
            second = top[1][1] if len(top) > 1 else 0
            if n >= MIN_VOTES and n >= MIN_LEAD * max(second, 1):
                accepted[str(fr["key"])] = dict(start=S, cluster=C, votes=n, runner_up=second,
                                                matched=matched, records=fr["records"])
    finally:
        db.close()
    path = os.path.join(case_dir, OVERRIDES)
    old = {}
    try:
        with open(path, encoding="utf-8") as f:
            old = json.load(f).get("fragments", {})
    except (OSError, ValueError):
        pass
    same = {k: (v["start"], v["cluster"]) for k, v in old.items()} == \
           {k: (v["start"], v["cluster"]) for k, v in accepted.items()}
    if accepted and not same:
        with open(path + ".tmp", "w", encoding="utf-8") as f:
            json.dump(dict(fragments=accepted), f, indent=1)
        os.replace(path + ".tmp", path)
        log(L(f"Volume start found from carved files for {len(accepted)} old MFT fragment(s) "
              f"({sum(v['records'] for v in accepted.values()):,} records)",
              f"Kazınan dosyalardan {len(accepted)} eski MFT parçasının birim başlangıcı bulundu "
              f"({sum(v['records'] for v in accepted.values()):,} kayıt)"))
    return accepted if (accepted and not same) else {}
