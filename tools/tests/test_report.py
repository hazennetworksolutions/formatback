"""Tests for ntfsrecon.report, plus an integration test: scan -> analyze -> extract -> validate -> report on the
synthetic fixtures.

Run:  python3 -m unittest tests.test_report -v      (from tools/)
"""
import csv
import glob
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from unittest import mock
from html.parser import HTMLParser

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, HERE)

from ntfsrecon import report as R  # noqa: E402
from ntfsrecon import validate as V  # noqa: E402

VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}


class Strict(HTMLParser):
    """Checks that every non-void element is closed in order; collects visible text."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack, self.errors, self.text, self.tags, self._skip = [], [], [], [], 0

    def handle_starttag(self, t, a):
        self.tags.append((t, dict(a)))
        if t not in VOID:
            self.stack.append(t)
        if t in ("script", "style"):
            self._skip += 1

    def handle_endtag(self, t):
        if t in ("script", "style"):
            self._skip -= 1
        if not self.stack or self.stack[-1] != t:
            self.errors.append(f"</{t}> but open: {self.stack[-3:]}")
            return
        self.stack.pop()

    def handle_data(self, d):
        if not self._skip:
            self.text.append(d)


def parse(path):
    with open(path, encoding="utf-8") as f:
        doc = f.read()
    p = Strict()
    p.feed(doc)
    p.close()
    return doc, p


class ReportChecks(unittest.TestCase):
    def setUp(self):
        # these tests assert the Turkish report texts (FORMATBACK_LANG=tr); English is the default
        env = mock.patch.dict(os.environ, {"FORMATBACK_LANG": "tr"})
        env.start()
        self.addCleanup(env.stop)

    def assertWellFormed(self, path):
        doc, p = parse(path)
        self.assertTrue(doc.startswith("<!DOCTYPE html>"))
        self.assertEqual(p.errors, [])
        self.assertEqual(p.stack, [])
        # self-contained: no external scripts, styles or images
        for t, a in p.tags:
            self.assertNotIn(t, ("link", "img", "iframe"))
            self.assertFalse(a.get("src"), (t, a))
            self.assertFalse((a.get("href") or "").startswith(("http:", "https:", "//")), (t, a))
        self.assertIn("prefers-color-scheme:dark", doc)
        self.assertIn('name="viewport"', doc)
        return doc, " ".join(p.text)


def write_manifest(path, rows):
    fields = ["status", "path", "volume", "recno", "seq", "is_dir", "in_use", "size", "sha256", "overlap_bytes",
              "si_modified", "notes"]
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fields, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow(r)


class Unit(ReportChecks):
    def setUp(self):
        super().setUp()
        self.dir = tempfile.mkdtemp(prefix="ntfsrecon_rep_")
        self.case = os.path.join(self.dir, "DISK07", "recon")
        self.out = os.path.join(self.dir, "DISK07", "RECOVERED")
        os.makedirs(self.case)
        os.makedirs(self.out)

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_minimal_inputs(self):
        write_manifest(os.path.join(self.out, "VOL1_old.manifest.csv"),
                       [dict(status="OK", path="a.txt", is_dir=0, size=5)])
        path = R.report(self.case, self.out)
        self.assertEqual(path, os.path.join(self.out, "REPORT.html"))
        doc, text = self.assertWellFormed(path)
        self.assertIn("analysis.json bulunamadı", text)
        self.assertIn("Denetim yapılmamış", text)

    def test_empty_out_dir(self):
        doc, text = self.assertWellFormed(R.report(self.case, self.out))
        self.assertIn("Manifest bulunamadı", text)

    def test_full_inputs(self):
        disk = os.path.dirname(self.case)
        with open(os.path.join(disk, "source_id.txt"), "w") as f:
            f.write("identity=X\nmodel=ST500DM002-1BD142\nata_serial=Z3T0ABCD\nsize=500107862016\n"
                    "logical_sector=512\nstarted=2026-11-20T10:00:00+03:00\n")
        with open(os.path.join(disk, "map_summary.txt"), "w") as f:
            f.write("   current pos:   500107 MB,  current status: finished\n"
                    "   domain size:   500107 MB,  in    1 area(s)\n"
                    "       rescued:   500106 MB,  in    3 area(s)  ( 99.99%)\n"
                    "    bad-sector:     8192 B,  in    2 area(s)  (  0.01%)\n")
        analysis = {"image_size": 500107862016, "sector_size": 512, "overwrite_map": "unverified",
                    "unverified_reasons": ["yeni $Bitmap okunamadı"],
                    "partitions": [{"index": 1, "scheme": "mbr", "type": "0x07", "start": 1048576, "size": 5 * 10 ** 11}],
                    "volumes": [{"id": 0, "role": "current", "start": 1048576, "cluster_size": 4096, "size": 5 * 10 ** 11,
                                 "records": 300},
                                {"id": 1, "role": "old", "start": 32256, "cluster_size": 4096, "size": 5 * 10 ** 11,
                                 "records": 1500, "geometry_source": "mft0", "fragments": [{}, {}]}]}
        with open(os.path.join(self.case, "analysis.json"), "w") as f:
            json.dump(analysis, f)
        rows = [dict(status="DIR", path="Fotoğraflar", is_dir=1, size=0)]
        rows += [dict(status="OK", path=f"Fotoğraflar/2012/IMG_{i:04d}.JPG", is_dir=0, size=2_000_000,
                      si_modified="2012-05-01T10:00:00Z") for i in range(40)]
        rows += [dict(status="OVERWRITTEN", path=f"Belgeler/eski{i}.doc", is_dir=0, size=1000 + i,
                      notes="overlap") for i in range(1200)]
        rows += [dict(status="SUSPECT", path="Belgeler/<script>alert(1)</script>.txt", is_dir=0, size=10,
                      notes="new_deleted"),
                 dict(status="OK", path="$ORPHANS/$DIR_77/not.txt", is_dir=0, size=10)]
        write_manifest(os.path.join(self.out, "VOL1_old.manifest.csv"), rows)
        write_manifest(os.path.join(self.out, "VOL0_current.manifest.csv"),
                       [dict(status="OK", path="Windows/explorer.exe", is_dir=0, size=100)])
        with open(os.path.join(self.out, "summary.json"), "w") as f:
            json.dump({"VOL1_old": {"OK": 41, "OVERWRITTEN": 1200, "SUSPECT": 1, "dirs_named_from_indx": 17},
                       "VOL0_current": {"OK": 1}}, f)
        with open(os.path.join(self.out, "CARVED.manifest.csv"), "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["status", "path", "ext", "size", "offset", "sha256", "photorec_name", "note"])
            for i in range(7):
                w.writerow(["KEPT", f"CARVED/jpg/f{i}.jpg", "jpg", 1000, i, "", "", ""])
            w.writerow(["DUP_NAMED", "", "jpg", 1000, 99, "", "", ""])
        with open(os.path.join(self.out, "validation.csv"), "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, V.VFIELDS)
            w.writeheader()
            w.writerow(dict(source="named", path="VOL1_old/Fotoğraflar/2012/IMG_0001.JPG", ext="jpg", size=2000000,
                            manifest_status="OK", check="corrupt", detail="ofset 99: görüntü verisinde geçersiz işaretçi",
                            checker="jpeg"))
            w.writerow(dict(source="named", path="VOL1_old/Belgeler/eski5.doc", ext="doc", size=1005,
                            manifest_status="OVERWRITTEN", check="corrupt", detail="OLE2 imzası yok", checker="ole2"))
            w.writerow(dict(source="carved", path="CARVED/jpg/f1.jpg", ext="jpg", size=1000,
                            manifest_status="KEPT", check="truncated", detail="EOI yok", checker="jpeg"))
            w.writerow(dict(source="named", path="VOL1_old/$ORPHANS/$DIR_77/not.txt", ext="txt", size=10,
                            manifest_status="OK", check="ok", detail="metin (utf-8)", checker="text"))
        doc, text = self.assertWellFormed(R.report(self.case, self.out))
        self.assertIn("DISK07", text)
        self.assertIn("ST500DM002-1BD142", text)
        self.assertIn("Diskin bir kısmı okunamadı", text)
        self.assertIn("Üzerine yazılma kontrolü yapılamadı", text)
        self.assertIn("yeni $Bitmap okunamadı", text)
        self.assertIn("eski $MFT'nin ilk kaydından", text)
        self.assertIn("bölümler yeniden oluşturulmuş", text)
        self.assertIn(R.fmt_int(1200), text)
        self.assertIn("1.200 dosya (ilk 500)", text)
        self.assertIn("CARVED", text)
        self.assertIn("$ORPHANS", text)
        self.assertNotIn("<script>alert", doc)                 # escaped
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", doc)
        self.assertIn("Fotoğraflar/2012", text)                # top folders
        self.assertIn("ofset 99", text)                        # validation failure list
        # the OVERWRITTEN list is capped and sorted by size (largest first)
        m = re.search(r'OVERWRITTEN: 1\.200 dosya.*?<tbody>(.*?)</tbody>', doc, re.S)
        self.assertEqual(m.group(1).count("<tr>"), R.LIST_CAP)
        self.assertLess(m.group(1).index("eski1199.doc"), m.group(1).index("eski1000.doc"))
        # headline: 41 OK files on the old volume (the new volume's file is reported separately)
        self.assertRegex(text, r"41\s+adıyla ve klasörüyle kurtarılan sağlam dosya")
        self.assertIn("7", text)

    def test_formatting(self):
        self.assertEqual(R.fmt_int(1234567), "1.234.567")
        self.assertEqual(R.fmt_bytes(1_500_000_000), "1,50 GB")
        self.assertEqual(R.fmt_pct(1, 3), "%33,3")
        mp = R.parse_map_summary("       rescued:   500106 MB,  in    3 area(s)  ( 99.99%)\n"
                                 "   current pos:   500107 MB,  current status: finished\n")
        self.assertEqual(mp["rescued"], ("500106 MB", "3", "99.99"))
        self.assertEqual(mp["current status"][0], "finished")


class Languages(unittest.TestCase):
    """The report (and the texts it shows) follow FORMATBACK_LANG: English by default, Turkish with "tr"."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="ntfsrecon_lang_")
        self.case = os.path.join(self.dir, "DISK09", "recon")
        self.out = os.path.join(self.dir, "DISK09", "RECOVERED")
        os.makedirs(self.case)
        os.makedirs(self.out)
        with open(os.path.join(self.case, "analysis.json"), "w") as f:
            json.dump({"image_size": 10 ** 9, "sector_size": 512, "overwrite_map": "ok", "partitions": [],
                       "volumes": [{"id": 1, "role": "old", "start": 0, "cluster_size": 4096, "size": 10 ** 9,
                                    "records": 1300, "geometry_source": "boot"}]}, f)
        rows = [dict(status="OK", path=f"Belgeler/a{i}.txt", is_dir=0, size=10) for i in range(5)]
        rows += [dict(status="OVERWRITTEN", path=f"Belgeler/b{i}.doc", is_dir=0, size=100 + i) for i in range(1200)]
        rows += [dict(status="OK", path="$ORPHANS/$DIR_5/c.txt", is_dir=0, size=10)]
        write_manifest(os.path.join(self.out, "VOL1_old.manifest.csv"), rows)
        with open(os.path.join(self.out, "validation.csv"), "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, V.VFIELDS)
            w.writeheader()
            # a resumed validation.csv may mix both languages: both "not recognized" prefixes are counted
            w.writerow(dict(source="named", path="VOL1_old/Belgeler/a0.txt", ext="txt", size=10,
                            manifest_status="OK", check="unsupported", detail="yapı tanınmadı: x", checker="text"))
            w.writerow(dict(source="named", path="VOL1_old/Belgeler/a1.txt", ext="txt", size=10,
                            manifest_status="OK", check="unsupported", detail="structure not recognized: x",
                            checker="text"))

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def render(self, lang):
        env = {"FORMATBACK_LANG": lang} if lang else {}
        with mock.patch.dict(os.environ, env):
            if not lang:
                os.environ.pop("FORMATBACK_LANG", None)
            doc, p = parse(R.report(self.case, self.out))
        self.assertEqual(p.errors, [])
        self.assertEqual(p.stack, [])
        return doc, " ".join(p.text)

    def test_english_is_default(self):
        doc, text = self.render(None)
        self.assertIn('<html lang="en">', doc)
        for s in ("Data recovery report: DISK09", "Files by status", "What to do now?", "Content check",
                  "1,200 files (first 500)", "Fully overwritten", "2 of them have a type signature"):
            self.assertIn(s, text)
        for s in ("Durumlara göre dosyalar", "Şimdi ne yapmalı?", "1.200 dosya"):
            self.assertNotIn(s, text)
        # machine-readable codes and folder names are never translated
        for s in ("OVERWRITTEN", "VOL1_old", "$ORPHANS"):
            self.assertIn(s, text)
        self.assertIn("toLocaleLowerCase('en')", doc)
        self.assertIn('<html lang="en">', self.render("xx")[0])          # unknown language -> English

    def test_turkish(self):
        doc, text = self.render("tr")
        self.assertIn('<html lang="tr">', doc)
        for s in ("Veri kurtarma raporu: DISK09", "Durumlara göre dosyalar", "Şimdi ne yapmalı?",
                  "İçerik denetimi", "1.200 dosya (ilk 500)", "Tamamen üzerine yazılmış",
                  "Bunların 2 tanesinde tür imzası var"):
            self.assertIn(s, text)
        for s in ("Files by status", "What to do now?", "1,200 files"):
            self.assertNotIn(s, text)
        for s in ("OVERWRITTEN", "VOL1_old", "$ORPHANS"):
            self.assertIn(s, text)

    def test_texts_follow_language(self):
        from ntfsrecon import i18n, progress
        empty = os.path.join(self.dir, "empty.txt")
        open(empty, "wb").close()
        with mock.patch.dict(os.environ, {"FORMATBACK_LANG": "en"}):
            self.assertEqual(i18n.L("a", "b"), "a")
            self.assertEqual(V.UNREC, "structure not recognized")
            self.assertEqual(V.check_file(empty)[2], "0 bytes")
            self.assertEqual(progress.stage_name(1), "Scan")
            self.assertEqual((R.fmt_int(1234567), R.fmt_bytes(1_500_000_000), R.fmt_pct(1, 3)),
                             ("1,234,567", "1.50 GB", "33.3%"))
            self.assertEqual(i18n.set_lang("TR"), "tr")
            self.assertEqual(i18n.LANG, "tr")
            self.assertEqual(i18n.L("a", "b"), "b")
            self.assertEqual(V.UNREC, "yapı tanınmadı")
            self.assertEqual(V.check_file(empty)[2], "0 bayt")
            self.assertEqual(progress.stage_name(1), "Tarama")
            self.assertEqual(i18n.set_lang("de"), "en")


class Integration(ReportChecks):
    """Full pipeline on synthetic fixtures, then validate + report."""

    def run_scenario(self, scenario):
        from test_e2e import fixture, run_pipeline
        img, tj = fixture(scenario)
        if not (os.path.exists(img) and os.path.exists(tj)):
            self.skipTest("fixture yok")
        with open(tj) as f:
            truth = json.load(f)
        work = tempfile.mkdtemp(prefix=f"ntfsrecon_rep_{scenario}_")
        try:
            a, s, rows, out = run_pipeline(img, work)
            case = os.path.join(work, "case")
            vs = V.validate(out, verbose=False, workers=2)
            self.assertGreater(vs["files"], 100)
            path = R.report(case, out)
            self.assertTrue(os.path.isfile(path))
            doc, text = self.assertWellFormed(path)

            with open(os.path.join(out, "summary.json")) as f:
                summary = json.load(f)
            for tag, st in summary.items():
                self.assertIn(tag, text)
                for k, v in st.items():
                    if k.isupper() and isinstance(v, int):
                        self.assertIn(R.fmt_int(v), text, f"{tag}.{k}")
                for k in ("dirs_named_from_indx", "dirs_unnamed", "skipped_deleted"):
                    if st.get(k):
                        self.assertIn(R.fmt_int(st[k]), text, f"{tag}.{k}")
            old = [t for t in summary if t.endswith("_old")]
            self.assertIn(R.fmt_bytes(sum(summary[t]["bytes_ok"] for t in old)), text)
            self.assertRegex(text, R.fmt_int(sum(summary[t].get("OK", 0) for t in old))
                             + r"\s+adıyla ve klasörüyle kurtarılan sağlam dosya")

            # intact files (per truth) must never be reported corrupt or truncated
            intact = {f["sha256"] for f in truth["files"]
                      if not f.get("is_dir") and f.get("sha256") and f["expect"] in ("recovered", "recovered_orphan")}
            sha = {}
            for m in glob.glob(os.path.join(out, "*.manifest.csv")):
                tag = os.path.basename(m)[:-len(".manifest.csv")]
                with open(m, encoding="utf-8") as f:
                    for r in csv.DictReader(f):
                        sha[f"{tag}/{r['path']}"] = r["sha256"]
            checked, bad = 0, []
            with open(os.path.join(out, "validation.csv"), encoding="utf-8") as f:
                for r in csv.DictReader(f):
                    if r["source"] == "named" and sha.get(r["path"]) in intact:
                        checked += 1
                        if r["check"] in (V.CORRUPT, V.TRUNC):
                            bad.append((r["path"], r["check"], r["detail"]))
            print(f"\n[{scenario}] validation={vs['by_check']} known-good={checked} false-alarms={len(bad)}")
            self.assertGreater(checked, 50)
            self.assertEqual(bad, [])
            # files whose first bytes were overwritten are caught
            with open(os.path.join(out, "validation.csv"), encoding="utf-8") as f:
                bs = [r for r in csv.DictReader(f) if r["manifest_status"] == "BAD_SIGNATURE"]
            if bs:
                self.assertGreater(sum(r["check"] == V.CORRUPT for r in bs), len(bs) // 2)
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def test_quickformat_same_offset(self):
        self.run_scenario("quickformat_same_offset")

    def test_windows_installed(self):
        self.run_scenario("windows_installed")


if __name__ == "__main__":
    unittest.main()
