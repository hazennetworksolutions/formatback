"""Compare an ntfsrecon extraction with a Windows-made truth.csv (windows_make_test_vhd.ps1).

    python3 compare_truth.py truth.csv OUT_DIR
Prints: exact (path+content), content found elsewhere (path lost), missing, timestamp agreement.
"""
import csv
import glob
import os
import sys
from collections import Counter


def norm_time(s: str) -> str:
    return s[:19] if s else ""


def main(truth_csv, out_dir):
    with open(truth_csv, encoding="utf-8-sig") as f:
        truth = list(csv.DictReader(f))
    rows = []
    for m in glob.glob(os.path.join(out_dir, "*.manifest.csv")):
        with open(m, encoding="utf-8") as f:
            rows.extend(r for r in csv.DictReader(f) if r["is_dir"] == "0")
    by_path = {r["path"]: r for r in rows}
    by_sha = {}
    for r in rows:
        by_sha.setdefault(r["sha256"], r)
    c = Counter()
    misses = []
    for t in truth:
        p = t["path"].lstrip("/")
        r = by_path.get(p)
        if r and r["sha256"] == t["sha256"]:
            c["exact"] += 1
            c["mtime_match"] += norm_time(r["si_modified"]) == norm_time(t["mtime"])
            c["ctime_match"] += norm_time(r["si_created"]) == norm_time(t["ctime"])
        elif t["sha256"] in by_sha:
            c["content_only"] += 1
            misses.append(("YOL", p, by_sha[t["sha256"]]["path"]))
        elif r:
            c["wrong_content"] += 1
            misses.append(("CONTENT", p, f"{r['status']} {r['notes']}"))
        else:
            c["missing"] += 1
            misses.append(("MISSING", p, ""))
    n = len(truth)
    print(f"{n} files in total")
    for k in ("exact", "content_only", "wrong_content", "missing"):
        print(f"  {k:14s} {c[k]:7d}  ({c[k] / max(n, 1) * 100:5.1f}%)")
    if c["exact"]:
        print(f"  time match (exact files): modified {c['mtime_match']}/{c['exact']}, created {c['ctime_match']}/{c['exact']}")
    st = Counter(r["status"] for r in rows)
    print(f"Statuses of the written files: {dict(st)}")
    for kind, p, extra in misses[:40]:
        print(f"  [{kind}] {p}  {extra}")


if __name__ == "__main__":
    main(*sys.argv[1:3])
