"""Tests for the carving stage (ntfsrecon.carve).

Unit tests use a fake `photorec` (a generated Python script that writes recup_dir.N files like PhotoRec does),
so they run without testdisk. The integration tests run the real PhotoRec on the synthetic fixtures after
scan/analyze/extract and are skipped when photorec is not installed.
Run:  python3 -m unittest tests.test_carve -v      (from tools/)
"""
import collections
import csv
import glob
import hashlib
import json
import io
import os
import random
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import textwrap
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.join(HERE, "..")
sys.path.insert(0, TOOLS)

from ntfsrecon import carve as C  # noqa: E402
from ntfsrecon.analyze import Ranges  # noqa: E402

FIX = os.path.join(HERE, "fixtures")

FAKE_PHOTOREC = r'''
import json, os, signal, sys, time
args = sys.argv[1:]
if args == ["/version"]:
    print("PhotoRec 7.2-fake, Data Recovery Utility, February 2024\n\nVersion: 7.2-fake")
    sys.exit(0)
recup = args[args.index("/d") + 1]
i = args.index("/cmd")
image, opts = args[i + 1], args[i + 2]
plan = json.load(open(os.environ["FAKE_PHOTOREC_PLAN"]))
stop = []
signal.signal(signal.SIGINT, lambda *a: stop.append(1))
log = open("photorec.log", "a")
log.write("Command line: PhotoRec %s\n\nDisk %s - 1 MB / 1 MiB (RO), sector size=%d\n"
          "Partition table type: None\n" % (" ".join(args), image, plan.get("sector_size", 512)))
log.flush()
img = open(image, "rb")

def files_in(n):
    d = "%s.%d" % (recup, n)
    return [x for x in os.listdir(d) if x[:1] in "fb"] if os.path.isdir(d) else []

for st in plan["steps"]:
    if stop:
        break
    k = st["do"]
    if k == "mkdir":
        os.makedirs("%s.%d" % (recup, st["dir"]), exist_ok=True)
    elif k == "file":
        d = "%s.%d" % (recup, st["dir"])
        os.makedirs(d, exist_ok=True)
        if "hex" in st:
            data = bytes.fromhex(st["hex"])
        else:
            img.seek(st["offset"])
            data = img.read(st["len"])
        with open(os.path.join(d, st["name"]), "wb") as f:
            f.write(data)
        log.write("%s/%s\t done\n" % (d, st["name"]))
        log.flush()
    elif k == "touch":
        open(st["path"], "w").close()
    elif k == "sleep":
        time.sleep(st["s"])
    elif k == "wait_gone":
        t0 = time.time()
        while files_in(st["dir"]) and time.time() - t0 < st.get("timeout", 10):
            time.sleep(0.02)
        if files_in(st["dir"]):
            log.write("NOT_INCREMENTAL dir %d\n" % st["dir"])
    elif k == "hang_once" and not os.path.exists(st["flag"]):
        open(st["flag"], "w").close()
        t0 = time.time()
        while not stop and time.time() - t0 < 30:
            time.sleep(0.02)
    elif k == "hang":
        t0 = time.time()
        while not stop and time.time() - t0 < 30:
            time.sleep(0.02)
if stop:
    log.write("SIGINT detected! PhotoRec has been killed.\n")
log.write("PhotoRec exited normally.\n")
log.close()
'''


def make_fake(dirpath):
    p = os.path.join(dirpath, "photorec.py" if os.name == "nt" else "photorec")
    with open(p, "w") as f:
        f.write(f"#!{sys.executable}\n" + textwrap.dedent(FAKE_PHOTOREC))
    os.chmod(p, os.stat(p).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return p


def sha(b):
    return hashlib.sha256(b).hexdigest()


def read_manifest(out):
    with open(os.path.join(out, C.MANIFEST), encoding="utf-8", newline="") as f:
        r = csv.DictReader(f)
        return r.fieldnames, list(r)


def tree_snapshot(root, skip=("__pycache__",)):
    snap = {}
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in skip]
        for fn in fns:
            p = os.path.join(dp, fn)
            st = os.stat(p)
            snap[os.path.relpath(p, root)] = (st.st_size, st.st_mtime_ns)
    return snap


class _Speed:
    def setUp(self):
        # these tests assert the Turkish messages (FORMATBACK_LANG=tr); English is the default
        env = mock.patch.dict(os.environ, {"FORMATBACK_LANG": "tr"})
        env.start()
        self.addCleanup(env.stop)
        self._saved = (C.POLL_SECONDS, C.SETTLE_SECONDS, C.STOP_GRACE_SECONDS, C._disk_usage)
        C.POLL_SECONDS, C.SETTLE_SECONDS, C.STOP_GRACE_SECONDS = 0.05, 0.0, 5.0

    def tearDown(self):
        C.POLL_SECONDS, C.SETTLE_SECONDS, C.STOP_GRACE_SECONDS, C._disk_usage = self._saved


class Names(unittest.TestCase):
    def test_parse(self):
        P = C.parse_photorec_name
        self.assertEqual(P("f0012345.jpg"), (12345, "jpg", None, False))
        self.assertEqual(P("b0000007.txt"), (7, "txt", None, True))
        self.assertEqual(P("f123456789.mov"), (123456789, "mov", None, False))
        self.assertEqual(P("f0012345_Title.pdf"), (12345, "pdf", "Title", False))
        self.assertEqual(P("f0012345_My.Report.v2.docx"), (12345, "docx", "My.Report.v2", False))
        self.assertEqual(P("f0012345_Ağaç ve Şükrü.doc"), (12345, "doc", "Ağaç ve Şükrü", False))
        self.assertEqual(P("f0002064"), (2064, "", None, False))
        self.assertEqual(P("f0002064_noext"), (2064, "", "noext", False))
        for bad in ("report.xml", "photorec.ses", "f12ab.jpg", "g0001.jpg", "f.jpg", ""):
            self.assertIsNone(P(bad), bad)

    def test_kept_names(self):
        self.assertEqual(C.kept_name(1048576, "pdf"), "f1048576.pdf")
        self.assertEqual(C.kept_name(512, ""), "f512")
        self.assertEqual(C.ext_dir("JPG"), "jpg")
        self.assertEqual(C.ext_dir(""), "noext")
        self.assertEqual(C.ext_dir("a/b"), "a_b")

    def test_command(self):
        cmd = C.photorec_command("photorec", "/x/disk.img", "/o/_photorec/recup_dir")
        self.assertEqual(cmd[:6], ["photorec", "/log", "/d", "/o/_photorec/recup_dir", "/cmd", "/x/disk.img"])
        opts = cmd[6].split(",")
        for k in ("partition_none", "wholespace", "everything", "enable", "search"):
            self.assertIn(k, opts)
        self.assertEqual(opts[opts.index("blocksize") + 1], "512")
        self.assertEqual(opts[-1], "search")
        self.assertEqual(opts[opts.index("dovecot") + 1], "disable")   # it "finds" files in plain zeros

    def test_ranges_half_open(self):
        r = Ranges([[8192, 12288], [16384, 20480]])
        self.assertTrue(r.contains(8192))
        self.assertTrue(r.contains(12287))
        self.assertFalse(r.contains(12288))
        self.assertFalse(r.contains(0))


class FakeRun(_Speed, unittest.TestCase):
    """Whole carve() flow against a fake photorec on a small synthetic image."""

    def setUp(self):
        super().setUp()
        self.tmp = tempfile.mkdtemp(prefix="carve_unit_")
        self.fake = make_fake(self.tmp)
        rng = random.Random(7)
        img = bytearray(rng.randbytes(1 << 20))
        self.blobs = {}

        def put(off, n, data=None):
            data = data if data is not None else rng.randbytes(n)
            img[off:off + len(data)] = data
            self.blobs[off] = bytes(data)
            return bytes(data)
        put(8192, 3000)                       # A: in claimed range         -> DUP_NAMED
        put(12288, 1500)                      # I: exactly at claimed end   -> not claimed -> KEPT
        put(16384, 2000)                      # B: in allocated range       -> NEW_FS
        self.named_blob = put(24576, 2500)    # C: same bytes as a named file -> DUP_HASH
        d = put(32768, 5000)                  # D: unique                   -> KEPT
        put(65536, 5000, d)                   # E: same bytes as D          -> DUP_HASH
        put(131072, 4000)                     # G: name with _extra part    -> KEPT
        put(163840, 900)                      # H: no extension             -> KEPT
        self.imgdir = os.path.join(self.tmp, "imgdir")
        os.makedirs(self.imgdir)
        self.image = os.path.join(self.imgdir, "disk.img")
        with open(self.image, "wb") as f:
            f.write(img)
        os.chmod(self.image, 0o444)
        self.case = os.path.join(self.tmp, "case")
        os.makedirs(self.case)
        for name, obj in (("analysis.json", {"image": self.image, "volumes": []}),
                          ("claimed_ranges.json", [[8192, 12288]]),
                          ("allocated_ranges.json", [[0, 4096], [16384, 20480]]),
                          ("suspect_ranges.json", [])):
            with open(os.path.join(self.case, name), "w") as f:
                json.dump(obj, f)
        self.out = os.path.join(self.tmp, "out")
        os.makedirs(self.out)
        with open(os.path.join(self.out, "VOL1_old.manifest.csv"), "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["status", "path", "volume", "is_dir", "size", "sha256"])
            w.writerow(["OK", "Belgeler/rapor.pdf", 1, 0, 2500, sha(self.named_blob)])
            w.writerow(["DIR", "Belgeler", 1, 1, 0, ""])
        self.plan_path = os.path.join(self.tmp, "plan.json")
        os.environ["FAKE_PHOTOREC_PLAN"] = self.plan_path

    def tearDown(self):
        super().tearDown()
        os.environ.pop("FAKE_PHOTOREC_PLAN", None)
        os.chmod(self.image, 0o644)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def plan(self, steps, sector_size=512):
        with open(self.plan_path, "w") as f:
            json.dump({"steps": steps, "sector_size": sector_size}, f)

    @staticmethod
    def f(d, off, n, name=None, ext="pdf", ss=512):
        return {"do": "file", "dir": d, "offset": off, "len": n,
                "name": name or f"f{off // ss:07d}.{ext}"}

    def standard_steps(self):
        f = self.f
        return [{"do": "mkdir", "dir": 1},
                f(1, 8192, 3000), f(1, 12288, 1500, ext="txt"), f(1, 16384, 2000, ext="exe"),
                {"do": "file", "dir": 1, "name": "report.xml", "hex": "3c3f786d6c3f3e"},
                {"do": "mkdir", "dir": 2}, {"do": "wait_gone", "dir": 1},
                f(2, 24576, 2500), f(2, 32768, 5000), f(2, 65536, 5000),
                {"do": "file", "dir": 2, "name": "f0000192.jpg", "hex": "ffd8ffe0" + "00" * 60},  # wrong bytes
                {"do": "mkdir", "dir": 3}, {"do": "wait_gone", "dir": 2},
                f(3, 131072, 4000, name="f0000256_My.Report.v2.docx"),
                f(3, 163840, 900, name="f0000320")]

    def test_statuses_manifest_and_incremental(self):
        self.plan(self.standard_steps())
        before = tree_snapshot(self.imgdir)
        s = C.carve(self.case, self.out, photorec=self.fake, verbose=False)
        self.assertTrue(s["done"], s)
        fields, rows = read_manifest(self.out)
        self.assertEqual(fields, ["status", "path", "ext", "size", "offset", "sha256", "photorec_name", "note"])
        by = {r["photorec_name"]: r for r in rows}
        self.assertEqual(len(rows), len(by), "duplicate rows")
        # f0000032.exe lies in space the current file system uses: that space is not carved at all any more
        exp = {"f0000016.pdf": "DUP_NAMED", "f0000024.txt": "KEPT",
               "f0000048.pdf": "DUP_HASH", "f0000064.pdf": "KEPT", "f0000128.pdf": "DUP_HASH",
               "f0000192.jpg": "KEPT", "f0000256_My.Report.v2.docx": "KEPT", "f0000320": "KEPT"}
        self.assertEqual({k: v["status"] for k, v in by.items()}, exp)
        self.assertIn("same_as:VOL1_old/Belgeler/rapor.pdf", by["f0000048.pdf"]["note"])
        self.assertIn("same_as:CARVED/pdf/f32768.pdf", by["f0000128.pdf"]["note"])
        self.assertIn("offset_unverified", by["f0000192.jpg"]["note"])
        self.assertEqual(by["f0000256_My.Report.v2.docx"]["path"], "CARVED/docx/f131072.docx")
        self.assertEqual(by["f0000256_My.Report.v2.docx"]["ext"], "docx")
        self.assertEqual(by["f0000320"]["path"], "CARVED/noext/f163840")
        for r in rows:
            off = int(r["offset"])
            if r["status"] == "KEPT":
                with open(os.path.join(self.out, r["path"]), "rb") as fh:
                    data = fh.read()
                self.assertEqual(sha(data), r["sha256"])
                self.assertEqual(int(r["size"]), len(data))
                if "offset_unverified" not in r["note"]:
                    self.assertEqual(self.blobs[off], data)
            else:
                self.assertEqual(r["path"], "")
        # dropped by offset are not hashed; the rest are
        self.assertEqual(by["f0000016.pdf"]["sha256"], "")
        self.assertEqual(by["f0000048.pdf"]["sha256"], sha(self.named_blob))
        # recup_dir.N was processed while photorec was still running (the fake waits for it)
        with open(os.path.join(self.out, C.LOG_COPY)) as fh:
            self.assertNotIn("NOT_INCREMENTAL", fh.read())
        self.assertFalse(os.path.exists(os.path.join(self.out, C.WORK_DIR)))
        self.assertFalse(os.path.exists(os.path.join(self.out, C.LOCK)))
        self.assertEqual(tree_snapshot(self.imgdir), before)
        with open(os.path.join(self.out, C.SUMMARY)) as fh:
            js = json.load(fh)
        self.assertEqual(js["counts"], {"KEPT": 5, "DUP_NAMED": 1, "NEW_FS": 0, "DUP_HASH": 2, "ERROR": 0})
        self.assertGreater(js["skipped_live_bytes"], 0)
        self.assertEqual(js["kept_by_ext"], {"docx": 1, "jpg": 1, "noext": 1, "pdf": 1, "txt": 1})
        self.assertEqual(js["bytes_kept"], 1500 + 5000 + 64 + 4000 + 900)
        self.assertEqual(js["photorec_version"], "7.2-fake")
        self.assertIn("partition_none", js["command_line"])
        self.assertTrue(js["done"])
        # done -> resume returns the summary without running anything (binary not even needed)
        again = C.carve(self.case, self.out, photorec="/nonexistent/photorec", verbose=False)
        self.assertEqual(again["counts"], js["counts"])
        # resume=False starts over without duplicating anything
        s2 = C.carve(self.case, self.out, photorec=self.fake, verbose=False, resume=False)
        self.assertEqual(s2["counts"], js["counts"])
        self.assertEqual(len(read_manifest(self.out)[1]), 8)

    def test_sector_size_from_log(self):
        f = self.f
        self.plan([f(1, 32768, 5000, ss=4096), f(1, 131072, 4000, ss=4096)], sector_size=4096)
        s = C.carve(self.case, self.out, photorec=self.fake, verbose=False)
        self.assertEqual(s["sector_size"], 4096)
        rows = read_manifest(self.out)[1]
        self.assertEqual(sorted(int(r["offset"]) for r in rows), [32768, 131072])
        self.assertTrue(all(r["status"] == "KEPT" and r["note"] == "" for r in rows), rows)

    def test_missing_binary(self):
        with self.assertRaises(C.CarveError) as cm:
            C.carve(self.case, self.out, photorec="/nonexistent/photorec", verbose=False)
        self.assertIn("testdisk", str(cm.exception))
        self.assertIn("bulunamadı", str(cm.exception))

    def test_low_space_before_start(self):
        C._disk_usage = lambda p: shutil._ntuple_diskusage(100, 99, 1)
        self.plan(self.standard_steps())
        s = C.carve(self.case, self.out, photorec=self.fake, verbose=False)
        self.assertFalse(s["done"])
        self.assertEqual(s["stopped"], "disk_full")
        self.assertTrue(any("yer az" in w for w in s["warnings"]))
        self.assertEqual(read_manifest(self.out)[1], [])

    def _stall_consts(self, **kw):
        names = ("STALL_SECONDS", "STALL_BYTES", "STALL_PROGRESS", "SKIP_BYTES", "SKIP_MAX", "SLOW_BUDGET")
        saved = {n: getattr(C, n) for n in names}
        self.addCleanup(lambda: [setattr(C, n, v) for n, v in saved.items()])
        vals = dict(STALL_SECONDS=0.3, STALL_BYTES=1 << 40, STALL_PROGRESS=1 << 40, SKIP_BYTES=64 << 10,
                    SKIP_MAX=256 << 10, SLOW_BUDGET=0.5)
        vals.update(kw)
        for n, v in vals.items():
            setattr(C, n, v)

    def _no_dup_offsets(self):
        rows = read_manifest(self.out)[1]
        offs = [r["offset"] for r in rows]
        self.assertEqual(len(offs), len(set(offs)), rows)
        return rows

    def test_stuck_photorec_is_restarted_where_it_stopped(self):
        self._stall_consts()
        f = self.f
        self.plan([f(1, 32768, 5000), f(1, 131072, 4000),
                   {"do": "hang_once", "flag": os.path.join(self.tmp, "hung")}, f(1, 163840, 900)])
        logs = []
        with mock.patch("sys.stderr", new=io.StringIO()) as err:
            s = C.carve(self.case, self.out, photorec=self.fake, verbose=True)
            logs = err.getvalue()
        self.assertTrue(s["done"], s)
        self.assertIn("takıldı", logs)
        self.assertNotIn("not_carved", s)
        rows = self._no_dup_offsets()
        self.assertEqual(s["counts"]["ERROR"], 0)
        st = {int(r["offset"]): r["status"] for r in rows}
        self.assertEqual(st[32768], "KEPT")                  # made before it got stuck
        self.assertEqual(st[131072 + 163840], "KEPT")        # made by the restarted run (its copy starts at 131072)
        with open(os.path.join(self.out, C.STATE)) as fh:
            state = json.load(fh)
        self.assertEqual((state["todo"], state["slow"], state["not_carved"]), ([], [], []))

    def test_area_that_stays_stuck_is_skipped_then_given_up(self):
        self._stall_consts()
        # every run makes two files and hangs while writing the second (that one is dropped as partial)
        # (offsets below SKIP_BYTES, so the last try of a skipped area really stops inside it)
        self.plan([self.f(1, 20480, 3000), self.f(1, 28672, 3000), {"do": "hang"}])
        s = C.carve(self.case, self.out, photorec=self.fake, verbose=False)
        self.assertTrue(s["done"], s)                            # the rest of the disk was still carved
        self.assertTrue(s.get("not_carved"), s)
        self.assertTrue(any("kazınamadı" in w for w in s["warnings"]), s["warnings"])
        given_up = s["not_carved_bytes"]
        self.assertGreater(given_up, 0)
        self.assertLess(given_up, 1 << 20)
        rows = self._no_dup_offsets()
        self.assertEqual(rows[0]["offset"], "20480")
        with open(os.path.join(self.out, C.STATE)) as fh:
            state = json.load(fh)
        self.assertEqual((state["todo"], state["slow"]), ([], []))
        # nothing to do on a second run
        again = C.carve(self.case, self.out, photorec=self.fake, verbose=False)
        self.assertTrue(again["done"])

    def test_old_window_state_is_carried_over(self):
        with open(os.path.join(self.out, C.STATE), "w") as fh:
            json.dump({"image": self.image, "window_size": 512 << 10, "next_window": 1}, fh)
        self.plan([self.f(1, 32768, 5000)])
        s = C.carve(self.case, self.out, photorec=self.fake, verbose=False)
        self.assertTrue(s["done"], s)
        rows = self._no_dup_offsets()
        self.assertEqual([int(r["offset"]) for r in rows], [(512 << 10) + 32768])  # the first window was done

    def test_parts_run_in_parallel(self):
        saved = C.WINDOW, C.OVERLAP
        C.WINDOW, C.OVERLAP = 256 << 10, 64 << 10
        self.addCleanup(lambda: setattr(C, "WINDOW", saved[0]) or setattr(C, "OVERLAP", saved[1]))
        self.plan([self.f(1, 4096 * 9, 2000), {"do": "sleep", "s": 0.6}])
        with mock.patch.object(C, "parallel_units", return_value=4):
            t0 = time.time()
            s = C.carve(self.case, self.out, photorec=self.fake, verbose=False)
            took = time.time() - t0
        self.assertTrue(s["done"], s)
        self.assertEqual(s["parallel"], 4)
        self.assertLess(took, 4 * 0.6 + 1.0)                  # 4 parts of 0.6 s each did not run one by one
        rows = self._no_dup_offsets()
        self.assertEqual(len([r for r in rows if r["status"] == "KEPT"]), 4)

    def test_disk_full_stops_then_resume(self):
        work = os.path.join(self.out, C.WORK_DIR)
        flags = os.path.join(work, "*", "lowdisk.flag")       # photorec runs in a folder of its own per part
        real = shutil.disk_usage

        def fake_usage(p):
            u = real(p)
            if glob.glob(flags):
                return shutil._ntuple_diskusage(u.total, u.total - 1, 1)
            return shutil._ntuple_diskusage(u.total, 0, u.total)
        C._disk_usage = fake_usage
        f = self.f
        first = [f(1, 32768, 5000), f(1, 12288, 1500), {"do": "sleep", "s": 0.5},
                 {"do": "touch", "path": "lowdisk.flag"}, f(1, 131072, 4000), {"do": "hang"}]
        self.plan(first)
        s = C.carve(self.case, self.out, photorec=self.fake, verbose=False)
        self.assertFalse(s["done"])
        self.assertEqual(s["stopped"], "disk_full")
        self.assertTrue(any("boş yer" in w for w in s["warnings"]), s["warnings"])
        rows = read_manifest(self.out)[1]
        st = {r["photorec_name"]: (r["status"], r["note"]) for r in rows}
        self.assertEqual(st["f0000064.pdf"][0], "KEPT")
        self.assertEqual(st["f0000256.pdf"], ("ERROR", "interrupted_partial"))
        kept_d = os.path.join(self.out, "CARVED/pdf/f32768.pdf")
        self.assertTrue(os.path.isfile(kept_d))
        mtime = os.stat(kept_d).st_mtime_ns
        # resume: photorec restarts from scratch; nothing is duplicated, the partial file is redone
        for x in glob.glob(flags):
            os.remove(x)
        self.plan([f(1, 32768, 5000), f(1, 12288, 1500), f(1, 131072, 4000), f(1, 163840, 900)])
        s = C.carve(self.case, self.out, photorec=self.fake, verbose=False)
        self.assertTrue(s["done"], s)
        rows = read_manifest(self.out)[1]
        offs = [r["offset"] for r in rows]
        self.assertEqual(len(offs), len(set(offs)), rows)
        self.assertEqual({r["photorec_name"]: r["status"] for r in rows},
                         {"f0000064.pdf": "KEPT", "f0000024.pdf": "KEPT", "f0000256.pdf": "KEPT",
                          "f0000320.pdf": "KEPT"})
        self.assertEqual(os.stat(kept_d).st_mtime_ns, mtime)
        self.assertEqual(s["counts"]["ERROR"], 0)


# ---------------------------------------------------------------- integration with the real photorec

def _intact(img, f):
    h = hashlib.sha256()
    for a, b in f["data_ranges"]:
        img.seek(a)
        h.update(img.read(b - a))
    return h.hexdigest() == f["sha256"]


def _our_artefacts(d):
    try:
        names = os.listdir(d)
    except OSError:
        return set()
    return {n for n in names if n.startswith(("photorec.", "recup_dir", "CARVED", "_photorec"))}


@unittest.skipUnless(shutil.which("photorec") or (os.name == "nt" and shutil.which("photorec_win")),
                     "photorec (testdisk) is not installed")
class RealPhotoRec(unittest.TestCase):
    def setUp(self):
        self._saved = (C.POLL_SECONDS,)
        C.POLL_SECONDS = 0.2

    def tearDown(self):
        (C.POLL_SECONDS,) = self._saved

    def test_zeros_make_no_files(self):
        # PhotoRec 7.2's dovecot signature matches plain zeros (hundreds of thousands of empty files per part)
        work = tempfile.mkdtemp(prefix="carve_zeros_")
        try:
            img = os.path.join(work, "zeros.img")
            with open(img, "wb") as f:
                f.truncate(32 << 20)
            exe = shutil.which("photorec") or shutil.which("photorec_win")
            subprocess.run(C.photorec_command(exe, img, os.path.join(work, "recup_dir")), cwd=work,
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=300, env=C._env())
            made = [f for dp, _d, fs in os.walk(work) for f in fs
                    if os.path.basename(dp).startswith("recup_dir") and f != "report.xml"]
            self.assertEqual(made, [])
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def _run(self, scenario):
        from ntfsrecon.analyze import analyze
        from ntfsrecon.extract import extract
        from ntfsrecon.scan import scan
        img = os.path.join(FIX, f"{scenario}.img")
        tj = os.path.join(FIX, f"{scenario}_truth.json")
        if not (os.path.exists(img) and os.path.exists(tj)):
            self.skipTest("fixture yok")
        with open(tj) as f:
            truth = json.load(f)
        # other people may be editing the repo concurrently: watch the image itself and look for our own
        # artefacts (photorec.log/.ses, recup_dir.N, CARVED*) outside the temp dir
        img_stat = os.stat(img)
        watched = [FIX, HERE, TOOLS, os.path.join(TOOLS, "ntfsrecon"), os.getcwd(), os.path.expanduser("~")]
        ours_before = {p: _our_artefacts(p) for p in watched}
        work = tempfile.mkdtemp(prefix=f"carve_{scenario}_")
        try:
            case, out = os.path.join(work, "case"), os.path.join(work, "out")
            scan(img, case, chunk_mib=4, progress=False)
            analyze(case, verbose=False)
            extract(case, out, verbose=False)
            s = C.carve(case, out, verbose=False)
            self.assertTrue(s["done"], s)
            fields, rows = read_manifest(out)
            self.assertEqual(fields, C.FIELDS)
            named = C.named_hashes(out)
            with open(os.path.join(case, "claimed_ranges.json")) as f:
                claimed = Ranges(json.load(f))
            with open(os.path.join(case, "allocated_ranges.json")) as f:
                alloc = Ranges(json.load(f))
            kept = [r for r in rows if r["status"] == "KEPT"]
            self.assertTrue(kept)
            self.assertNotIn("ERROR", {r["status"] for r in rows})
            with open(img, "rb") as im:
                for r in rows:
                    off = int(r["offset"])
                    self.assertNotIn("offset_unverified", r["note"], r)
                    self.assertEqual(off % 512, 0)
                    if r["status"] == "DUP_NAMED":
                        self.assertTrue(claimed.contains(off))
                    if r["status"] == "NEW_FS":
                        self.assertTrue(alloc.contains(off) and not claimed.contains(off))
                for r in kept:
                    off = int(r["offset"])
                    p = os.path.join(out, r["path"])
                    with open(p, "rb") as fh:
                        data = fh.read()
                    im.seek(off)
                    # the carved file's bytes are the image bytes at the computed absolute offset
                    self.assertEqual(im.read(min(len(data), 65536)), data[:65536], r)
                    self.assertEqual(sha(data), r["sha256"])
                    self.assertNotIn(r["sha256"], named, r)
                    self.assertFalse(claimed.contains(off) or alloc.contains(off), r)
                self.assertEqual(len({r["sha256"] for r in kept}), len(kept))
                # old files whose MFT record was lost: kept when photorec can carve them and the data is intact
                kept_sha = {r["sha256"]: r for r in kept}
                lost = [f for f in truth["files"] if f["expect"] == "record_lost" and not f.get("is_dir")
                        and f.get("data_ranges") and f.get("sha256")]
                stats = collections.Counter()
                missing_pdf = []
                for f in lost:
                    ext = f["path"].rsplit(".", 1)[-1].lower()
                    intact = _intact(im, f)
                    hit = kept_sha.get(f["sha256"])
                    stats["lost_nonresident"] += 1
                    stats["intact"] += intact
                    stats["kept_exact"] += bool(hit)
                    if hit:
                        stats[f"kept_exact_{ext}"] += 1
                    if intact and ext == "pdf":
                        stats["intact_pdf"] += 1
                    if hit:
                        self.assertTrue(intact)
                        self.assertEqual(int(hit["offset"]), f["data_ranges"][0][0])
                    # PhotoRec carves the synthetic PDFs exactly (header .. %%EOF); other synthetic types
                    # (random bodies) are not valid enough for its checks
                    if (ext == "pdf" and intact and f["layout"] == "contiguous" and f["sha256"] not in named
                            and not claimed.contains(f["data_ranges"][0][0])
                            and not alloc.contains(f["data_ranges"][0][0]) and not hit):
                        missing_pdf.append(f["path"])
                self.assertEqual(missing_pdf, [])
            self.assertFalse(os.path.exists(os.path.join(out, C.WORK_DIR)))
            st = os.stat(img)
            self.assertEqual((st.st_size, st.st_mtime_ns), (img_stat.st_size, img_stat.st_mtime_ns))
            for p in watched:
                self.assertEqual(_our_artefacts(p), ours_before[p], f"carving left a file under {p}")
            for dp, _dns, fns in os.walk(work):
                for fn in fns:
                    self.assertTrue(os.path.realpath(os.path.join(dp, fn)).startswith(os.path.realpath(work)))
            print(f"\n[{scenario}] {s['counts']} saklanan={s['kept_by_ext']} record_lost: {dict(stats)}")
        finally:
            if os.environ.get("KEEP"):
                print("   work folder:", work)
            else:
                shutil.rmtree(work, ignore_errors=True)

    def test_quickformat_same_offset(self):
        self._run("quickformat_same_offset")

    def test_windows_installed(self):
        self._run("windows_installed")


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(shutil.which("photorec") or (os.name == "nt" and shutil.which("photorec_win")),
                     "photorec (testdisk) is not installed")
class WindowedCarving(unittest.TestCase):
    """The image is carved in windows that hold only the free areas: small windows must give the same files
    (no duplicates, every offset verified) as one big window."""

    def _carve(self, img, work, window, overlap):
        from ntfsrecon.analyze import analyze
        from ntfsrecon.extract import extract
        from ntfsrecon.scan import scan
        case, out = os.path.join(work, "case"), os.path.join(work, "out")
        scan(img, case, chunk_mib=4, progress=False)
        analyze(case, verbose=False)
        extract(case, out, verbose=False)
        saved = (C.WINDOW, C.OVERLAP, C.POLL_SECONDS)
        C.WINDOW, C.OVERLAP, C.POLL_SECONDS = window, overlap, 0.2
        try:
            s = C.carve(case, out, verbose=False)
        finally:
            C.WINDOW, C.OVERLAP, C.POLL_SECONDS = saved
        self.assertTrue(s["done"], s)
        return s, read_manifest(out)[1]

    def test_small_windows_match_one_window(self):
        img = os.path.join(FIX, "quickformat_same_offset.img")
        if not os.path.exists(img):
            self.skipTest("fixture yok")
        d = tempfile.mkdtemp(prefix="carvewin_")
        try:
            s1, big = self._carve(img, os.path.join(d, "a"), 1 << 40, 1 << 20)
            s2, small = self._carve(img, os.path.join(d, "b"), 16 << 20, 1 << 20)
            for rows in (big, small):
                offs = [r["offset"] for r in rows]
                self.assertEqual(len(offs), len(set(offs)), "a file was recorded twice")
                self.assertFalse([r for r in rows if "offset_unverified" in r["note"]])
            k1 = {r["sha256"] for r in big if r["status"] == "KEPT"}
            k2 = {r["sha256"] for r in small if r["status"] == "KEPT"}
            self.assertTrue(k1)
            # a window border can cut a file that starts before the overlap; nothing else may differ
            self.assertGreaterEqual(len(k1 & k2), len(k1) - 2, (len(k1), len(k2)))
        finally:
            shutil.rmtree(d)


class FakeTransportStreams(unittest.TestCase):
    """PhotoRec calls random data ".ts" by the hundred thousand (seen on a real disk): only real streams stay."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="carve_ts_")
        rng = random.Random(3)
        self.real_ts = b"".join(b"\x47" + rng.randbytes(187) for _ in range(2000))           # 188-byte packets
        self.real_m2ts = b"".join(rng.randbytes(4) + b"\x47" + rng.randbytes(187) for _ in range(2000))
        self.fake_small = b"\x47" + rng.randbytes(1500)
        self.fake_big = b"\x47" + rng.randbytes(300_000).replace(b"\x47", b"\x00")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _w(self, rel, data):
        p = os.path.join(self.tmp, *rel.split("/"))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)
        return p

    def test_junk_stream(self):
        self.assertEqual(C.junk_stream(self._w("a.ts", self.real_ts), "ts"), "")
        self.assertEqual(C.junk_stream(self._w("b.m2ts", self.real_m2ts), "m2ts"), "")
        self.assertEqual(C.junk_stream(self._w("c.ts", self.fake_small), "ts"), "ts_too_small")
        self.assertEqual(C.junk_stream(self._w("d.ts", self.fake_big), "ts"), "ts_no_sync")
        self.assertEqual(C.junk_stream(self._w("e.jpg", self.fake_small), "jpg"), "")      # other types untouched

    def test_prune_old_fakes(self):
        rows = []
        for i, (ext, data) in enumerate((("ts", self.real_ts), ("ts", self.fake_small), ("m2ts", self.fake_big),
                                         ("jpg", self.fake_small))):
            rel = f"CARVED/{ext}/f{i:06d}.{ext}"
            self._w(rel, data)
            rows.append(dict(status="KEPT", path=rel, ext=ext, size=len(data), offset=i * 4096, sha256=sha(data),
                             photorec_name="", note=""))
        rows.append(dict(status="DUP_HASH", path="", ext="ts", size=10, offset=99, sha256="", photorec_name="", note=""))
        C._write_manifest(os.path.join(self.tmp, C.MANIFEST), rows)
        self.assertEqual(C.prune_junk(self.tmp, log=lambda *a: None), 2)
        left = C._read_manifest(os.path.join(self.tmp, C.MANIFEST))
        self.assertEqual(sorted(r["path"] for r in left if r["path"]),
                         ["CARVED/jpg/f000003.jpg", "CARVED/ts/f000000.ts"])
        self.assertEqual(len(left), 3)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "CARVED", "ts", "f000001.ts")))
        self.assertTrue(os.path.exists(os.path.join(self.tmp, "CARVED", "ts", "f000000.ts")))
        self.assertEqual(C.prune_junk(self.tmp, log=lambda *a: None), 0)       # second run: nothing to do
