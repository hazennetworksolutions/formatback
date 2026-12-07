"""End-to-end: scan -> analyze -> extract on synthetic images, compared with the builder's ground truth.

Images and truth JSON live in tests/fixtures/<scenario>.img / <scenario>_truth.json (made by build_synthetic.py).
Run:  python3 -m unittest tests.test_e2e -v      (from tools/)
"""
import csv
import glob
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

from ntfsrecon.analyze import analyze  # noqa: E402
from ntfsrecon.extract import extract  # noqa: E402
from ntfsrecon.scan import scan  # noqa: E402

FIX = os.path.join(HERE, "fixtures")
# Scenarios without a committed fixture are built once by build_synthetic.py into this cache.
CACHE = os.environ.get("NTFSRECON_FIXTURE_CACHE") or os.path.join(tempfile.gettempdir(), "ntfsrecon_fixtures")


def fixture(scenario):
    img = os.path.join(FIX, f"{scenario}.img")
    tj = os.path.join(FIX, f"{scenario}_truth.json")
    if os.path.exists(img) and os.path.exists(tj):
        return img, tj
    img = os.path.join(CACHE, f"{scenario}.img")
    tj = os.path.join(CACHE, f"{scenario}_truth.json")
    if not (os.path.exists(img) and os.path.exists(tj)):
        sys.path.insert(0, HERE)
        import build_synthetic  # noqa: E402
        os.makedirs(CACHE, exist_ok=True)
        truth = build_synthetic.build(scenario, img)
        with open(tj + ".tmp", "w") as f:
            json.dump(truth, f)
        os.replace(tj + ".tmp", tj)
    return img, tj


def run_pipeline(img, work):
    case = os.path.join(work, "case")
    out = os.path.join(work, "out")
    scan(img, case, chunk_mib=4, progress=False)
    a = analyze(case, verbose=False)
    s = extract(case, out, verbose=False, include_current=True)
    rows = []
    for m in glob.glob(os.path.join(out, "*.manifest.csv")):
        with open(m, encoding="utf-8") as f:
            rows.extend(csv.DictReader(f))
    return a, s, rows, out


def _norm(path):
    # components longer than 255 UTF-8 bytes are legitimately shortened on ext4: compare a prefix
    return "/".join(c if len(c.encode()) <= 255 else c[:60] + "…" for c in path.split("/"))


def _norm_ours(path):
    return "/".join(c[:60] + "…" if "~" in c and len(c.encode()) > 200 else c for c in path.split("/"))


def evaluate(truth, rows):
    by_path = {_norm_ours(r["path"]): r for r in rows if r["is_dir"] == "0"}
    by_sha = {}
    for r in rows:
        if r["sha256"]:
            by_sha.setdefault(r["sha256"], []).append(r)
    res = {"exact": 0, "content_only": 0, "missing": 0, "status_mismatch": 0, "unexpected_ok": 0,
           "wrong_ok": 0, "undetectable_ok": 0}
    problems = []
    statuses = {}
    for r in rows:
        statuses[r["status"]] = statuses.get(r["status"], 0) + 1
    res["statuses"] = statuses
    for f in truth["files"]:
        if f.get("is_dir"):
            continue
        exp = f["expect"]
        got = by_path.get(_norm(f["path"]))
        if (not got or got["sha256"] != f.get("sha256")) and f.get("path_alt"):
            got = by_path.get(_norm(f["path_alt"])) or got
        # a file reported OK must have exactly the true content
        if got and got["status"] == "OK" and f.get("sha256") and got["sha256"] != f["sha256"]:
            res["wrong_ok"] += 1
            problems.append(f"marked OK but the content is wrong: {f['path']} ({exp})")
        if exp in ("recovered", "recovered_orphan", "encrypted_raw"):
            if got and got["sha256"] == f["sha256"]:
                res["exact"] += 1
            elif f["sha256"] in by_sha:
                res["content_only"] += 1
                if exp == "recovered":
                    problems.append(f"different path: {f['path']} -> {by_sha[f['sha256']][0]['path']}")
            else:
                res["missing"] += 1
                problems.append(f"not found ({exp}): {f['path']} [{f.get('layout')}] got={got and got['status']}")
        elif exp == "undetectable_damage":
            hit = got or next((r for r in rows if r["recno"] == str(f.get("recno"))), None)
            res["undetectable_flagged"] = res.get("undetectable_flagged", 0) + bool(hit and hit["status"] != "OK")
            res["undetectable_total"] = res.get("undetectable_total", 0) + 1
            if hit and hit["status"] == "OK":
                res["undetectable_ok"] += 1
                problems.append(f"in an area the new system wrote and freed, but marked OK: {f['path']}")
        elif exp in ("overwritten", "partial"):
            hit = got or next((r for r in rows if r["recno"] == str(f.get("recno"))), None)
            if hit and hit["status"] == "OK":
                res["unexpected_ok"] += 1
                problems.append(f"overwritten but marked OK: {f['path']}")
    return res, problems


class E2E(unittest.TestCase):
    pass


def _make(scenario):
    def test(self):
        img, tj = fixture(scenario)
        if not (os.path.exists(img) and os.path.exists(tj)):
            self.skipTest("fixture yok")
        with open(tj) as f:
            truth = json.load(f)
        work = tempfile.mkdtemp(prefix=f"ntfsrecon_{scenario}_")
        try:
            a, s, rows, out = run_pipeline(img, work)
            res, problems = evaluate(truth, rows)
            want = sum(1 for f in truth["files"] if not f.get("is_dir") and f["expect"] in ("recovered", "recovered_orphan", "encrypted_raw"))
            print(f"\n[{scenario}] beklenen={want} {res} birimler="
                  f"{[(v['role'], v['start'], v['cluster_size'], v.get('records')) for v in a['volumes']]}")
            for p in problems[:25]:
                print("   -", p)
            # geometry check for old volumes
            for tv in truth.get("volumes", []):
                if tv["role"] == "old":
                    self.assertTrue(any(v["start"] == tv["start"] and v["cluster_size"] == tv["cluster_size"]
                                        for v in a["volumes"]), f"old volume geometry not found: {tv}")
            self.assertEqual(res["missing"], 0, problems[:10])
            self.assertEqual(res["unexpected_ok"], 0, problems[:10])
            self.assertEqual(res["wrong_ok"], 0, problems[:10])
            self.assertEqual(res["undetectable_ok"], 0, problems[:10])
            self.assertNotIn("ERROR", res["statuses"], problems[:10])
        finally:
            if os.environ.get("KEEP"):
                print("   work folder:", work)
            else:
                shutil.rmtree(work, ignore_errors=True)
    return test


for _sc in ("plain", "quickformat_same_offset", "repartitioned_shift", "fragmented_and_sparse",
            "windows_installed", "compressed_efs"):
    setattr(E2E, f"test_{_sc}", _make(_sc))


class E2ERobustness(unittest.TestCase):
    def test_new_bitmap_lost_means_unverified(self):
        """windows_installed with the new $Bitmap record wiped: nothing non-resident may be reported OK."""
        img, tj = fixture("windows_installed")
        with open(tj) as f:
            truth = json.load(f)
        work = tempfile.mkdtemp(prefix="ntfsrecon_nobitmap_")
        try:
            new = next(v for v in truth["volumes"] if v["role"] == "new")
            with open(img, "rb") as f:
                data = bytearray(f.read())
            off = new["start"] + new["mft_lcn"] * new["cluster_size"] + 6 * new["record_size"]
            self.assertEqual(bytes(data[off:off + 4]), b"FILE")
            data[off:off + new["record_size"]] = bytes(new["record_size"])
            img2 = os.path.join(work, "img")
            with open(img2, "wb") as f:
                f.write(data)
            a, s, rows, out = run_pipeline(img2, work)
            self.assertEqual(a["overwrite_map"], "unverified")
            res, problems = evaluate(truth, rows)
            self.assertEqual(res["missing"], 0, problems[:10])
            self.assertEqual(res["unexpected_ok"], 0, problems[:10])
            self.assertEqual(res["wrong_ok"], 0, problems[:10])
            self.assertEqual(res["undetectable_ok"], 0, problems[:10])
            self.assertIn("UNVERIFIED", res["statuses"])
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def test_one_bad_file_and_long_paths_do_not_stop_the_run(self):
        from ntfsrecon import extract as EX
        img, tj = fixture("plain")
        work = tempfile.mkdtemp(prefix="ntfsrecon_robust_")
        orig_ws, orig_max = EX.write_stream, EX.MAX_PATH_BYTES
        calls = {"n": 0}

        def flaky(*a, **k):
            calls["n"] += 1
            if calls["n"] == 3:
                raise OSError(28, "No space left on device (simulated)")
            return orig_ws(*a, **k)
        try:
            EX.write_stream = flaky
            EX.MAX_PATH_BYTES = len(os.fsencode(os.path.join(work, "out", "VOL0_current"))) + 40
            a, s, rows, out = run_pipeline(img, work)
            errors = [r for r in rows if r["status"] == "ERROR"]
            self.assertEqual(len(errors), 1)
            self.assertIn("simulated", errors[0]["notes"])
            longs = [r for r in rows if r["path"].startswith("$LONGPATH/")]
            self.assertTrue(longs)
            self.assertTrue(all(r["orig_path"] and "long_path" in r["notes"] for r in longs))
            for r in longs:
                if r["is_dir"] == "0" and r["status"] == "OK":
                    self.assertTrue(os.path.isfile(os.path.join(out, "VOL0_current", r["path"])))
            self.assertGreater(sum(r["status"] == "OK" for r in rows), 90)
        finally:
            EX.write_stream, EX.MAX_PATH_BYTES = orig_ws, orig_max
            shutil.rmtree(work, ignore_errors=True)

if __name__ == "__main__":
    unittest.main()
