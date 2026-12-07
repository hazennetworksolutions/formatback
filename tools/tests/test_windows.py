"""Windows port: file names, imager (with simulated bad / slow / vanished disk), unread sectors -> INCOMPLETE."""
import csv
import hashlib
import json
import os
import random
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from ntfsrecon import rawio  # noqa: E402
from ntfsrecon.extract import Namer, safe_name  # noqa: E402
from winsaver.imager import Imager, ReadError  # noqa: E402
from winsaver.mapfile import Mapfile  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))


def _rb(p):
    with open(p, "rb") as f:
        return f.read()
FIX = os.path.join(HERE, "fixtures")


class WinNames(unittest.TestCase):
    def test_bad_chars_and_reserved(self):
        self.assertEqual(safe_name("a:b.txt", 5, win=True), "a_b.txt")          # ':' would be an ADS!
        self.assertEqual(safe_name('x<>"|?*\\/y', 5, win=True), "x________y")
        self.assertEqual(safe_name("CON", 5, win=True), "_CON")
        self.assertEqual(safe_name("nul.txt", 5, win=True), "_nul.txt")
        self.assertEqual(safe_name("COM1.log", 5, win=True), "_COM1.log")
        self.assertEqual(safe_name("CONSOLE.txt", 5, win=True), "CONSOLE.txt")
        self.assertEqual(safe_name("dosya. ", 5, win=True), "dosya_")
        self.assertEqual(safe_name("...", 5, win=True), "_")
        self.assertEqual(safe_name("ğüşıöç İ.doc", 5, win=True), "ğüşıöç İ.doc")

    def test_length_utf16(self):
        n = safe_name("ş" * 300 + ".txt", 7, win=True)
        self.assertLessEqual(len(n), 255)
        self.assertTrue(n.endswith("~7.txt"))
        n = safe_name("ş" * 200, 7, win=True)     # 200 UTF-16 units: fine on NTFS (400 bytes in UTF-8)
        self.assertEqual(n, "ş" * 200)
        n = safe_name("ş" * 200, 7, win=False)    # ext4: 255 bytes
        self.assertLessEqual(len(n.encode()), 255)

    def test_case_insensitive_namer(self):
        nm = Namer(win=True)
        self.assertEqual(nm.take("A", "Rapor.doc", 1), ("Rapor.doc", False))
        b, ren = nm.take("A", "RAPOR.DOC", 2)
        self.assertTrue(ren)
        self.assertNotEqual(b.upper(), "RAPOR.DOC")
        self.assertEqual(nm.take("a", "x", 3)[1], False)
        self.assertEqual(nm.take("A", "X", 4)[1], True)        # same folder on Windows
        self.assertEqual(nm.take("A", "ılık", 5)[1], False)
        self.assertEqual(nm.take("A", "ILIK", 6)[1], True)     # dotless ı upper() == I: treat as equal
        lin = Namer(win=False)
        self.assertEqual(lin.take("A", "x", 1)[1], False)
        self.assertEqual(lin.take("A", "X", 2)[1], False)


class RawIO(unittest.TestCase):
    def test_pread_binary(self):
        d = tempfile.mkdtemp()
        try:
            p = os.path.join(d, "x.bin")
            data = bytes(range(256)) * 64 + b"\r\n\x1a\r\n"
            with open(p, "wb") as f:
                f.write(data)
            fd = rawio.open_ro(p)
            try:
                self.assertEqual(rawio.size_of(fd), len(data))
                self.assertEqual(rawio.pread(fd, len(data), 0), data)
                self.assertEqual(rawio.pread(fd, 10, len(data) - 5), data[-5:])
            finally:
                os.close(fd)
        finally:
            shutil.rmtree(d)


class FakeDisk:
    def __init__(self, size, ss=512, bad=(), flaky=(), slow=(), gone_at=None, seed=1):
        rnd = random.Random(seed)
        self.data = bytes(rnd.getrandbits(8) for _ in range(size))
        self.size, self.sector_size = size, ss
        self.bad = set(bad)            # sector numbers never readable
        self.flaky = dict.fromkeys(flaky, 1)   # readable after one failure
        self.slow = set(slow)          # sector numbers whose read is slow
        self.gone_at = gone_at
        self.reads = 0
        self.clock_t = 0.0

    def clock(self):
        return self.clock_t

    def read(self, off, n):
        self.reads += 1
        if self.gone_at is not None and self.reads >= self.gone_at:
            raise ReadError("gone", 1167, "çıkarıldı")
        secs = range(off // self.sector_size, (off + n) // self.sector_size)
        self.clock_t += 0.01
        if any(s in self.slow for s in secs):
            self.clock_t += 10
        for s in secs:
            if s in self.bad:
                raise ReadError("bad", 23, "CRC")
            if self.flaky.get(s):
                self.flaky[s] -= 1
                raise ReadError("bad", 1117, "IO")
        return self.data[off:off + n]


class ImagerTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.img = os.path.join(self.d, "disk.img")
        self.map = os.path.join(self.d, "disk.map")

    def tearDown(self):
        shutil.rmtree(self.d)

    def run_im(self, disk, confirmed=False, chunk=64 * 1024):
        im = Imager(disk, self.img, self.map, log=lambda *a, **k: None, chunk=chunk, clock=disk.clock,
                    rate_log_dir=self.d)
        return im.run(confirmed=confirmed), im

    def test_clean_disk(self):
        disk = FakeDisk(1 << 20)
        st, _ = self.run_im(disk)
        self.assertEqual(st, "done")
        self.assertEqual(_rb(self.img), disk.data)
        m = Mapfile.load(self.map, disk.size)
        self.assertTrue(m.done())
        self.assertEqual(m.summary()["rescued"], disk.size)

    def test_bad_sectors_ask_then_scrape(self):
        size = 1 << 20
        disk = FakeDisk(size, bad={300, 301, 1500}, flaky={900})
        st, im = self.run_im(disk)
        self.assertEqual(st, "need_confirm")       # human must type CONTINUE
        self.assertIn("unreadable", im.stop_reason)
        st, _ = self.run_im(disk, confirmed=True)  # resume from the map
        self.assertEqual(st, "done")
        m = Mapfile.load(self.map, size)
        bad = [(p, s) for p, s, stt in m.blocks if stt == "-"]
        self.assertEqual([(p // 512, s // 512) for p, s in bad], [(300, 2), (1500, 1)])
        self.assertEqual(sum(s for _, s in bad), 3 * 512)
        img = _rb(self.img)
        good = bytearray(disk.data)
        for s in (300, 301, 1500):
            good[s * 512:(s + 1) * 512] = b"\0" * 512
        self.assertEqual(img, bytes(good))     # every readable byte, incl. the flaky sector, is exact

    def test_slow_disk_stops(self):
        disk = FakeDisk(1 << 20, slow=set(range(0, 2048, 128)))
        st, im = self.run_im(disk)
        self.assertEqual(st, "need_confirm")
        self.assertIn("slowly", im.stop_reason)

    def test_gone_disk_resumes_exactly(self):
        disk = FakeDisk(1 << 20, gone_at=5)
        st, _ = self.run_im(disk)
        self.assertEqual(st, "gone")
        m = Mapfile.load(self.map, disk.size)
        self.assertEqual(m.total("-*"), 0)        # nothing marked bad for a vanished disk
        disk.gone_at = None
        st, _ = self.run_im(disk)
        self.assertEqual(st, "done")
        self.assertEqual(hashlib.sha256(_rb(self.img)).hexdigest(),
                         hashlib.sha256(disk.data).hexdigest())

    def test_resume_short_image_file(self):
        """A preparation that was cut short leaves a smaller image file: resume extends it, data stays exact."""
        disk = FakeDisk(1 << 20, gone_at=3)
        st, _ = self.run_im(disk)
        self.assertEqual(st, "gone")
        with open(self.img, "r+b") as f:
            m = Mapfile.load(self.map, disk.size)
            end = max(p + n for p, n, s_ in m.blocks if s_ == "+")
            f.truncate(end)                     # as if the file had been only partly prepared
        disk.gone_at = None
        st, _ = self.run_im(disk)
        self.assertEqual(st, "done")
        self.assertEqual(_rb(self.img), disk.data)

    def test_refuses_image_without_map(self):
        open(self.img, "wb").close()
        with self.assertRaises(RuntimeError):
            self.run_im(FakeDisk(4096))

    def test_mapfile_roundtrip_ddrescue_format(self):
        m = Mapfile(self.map, 10 * 512)
        m.set(512, 1024, "+")
        m.set(2048, 512, "-")
        m.save()
        txt = _rb(self.map).decode()
        self.assertIn("0x00000200  0x00000400  +", txt)
        m2 = Mapfile.load(self.map, 10 * 512)
        self.assertEqual(m2.blocks, m.blocks)


class UnreadSectorsAreIncomplete(unittest.TestCase):
    """A file lying in sectors the imager could not read must never be OK."""

    def test_unread_map(self):
        from ntfsrecon.__main__ import run_all
        src = os.path.join(FIX, "quickformat_same_offset.img")
        truth = None
        d = tempfile.mkdtemp()
        try:
            img = os.path.join(d, "disk.img")
            shutil.copy(src, img)
            size = os.path.getsize(img)
            # pick an old, non-resident, recovered file and declare 1 sector of its data unread
            from ntfsrecon.scan import scan
            from ntfsrecon.analyze import analyze
            from ntfsrecon.extract import extract
            case, out = os.path.join(d, "recon"), os.path.join(d, "out0")
            scan(img, case, progress=False)
            analyze(case, verbose=False)
            extract(case, out, verbose=False, dry_run=True)
            import csv
            with open(os.path.join(out, "VOL1_old.manifest.csv"), encoding="utf-8") as f:
                rows = list(csv.DictReader(f))
            target = next(r for r in rows if r["status"] == "OK" and int(r["size"] or 0) > 8192)
            # locate its first data cluster from the db
            from ntfsrecon.extract import collect_data, _load  # noqa: F401
            with open(os.path.join(case, "analysis.json")) as f:
                a = json.load(f)
            vol = next(v for v in a["volumes"] if v["role"] == "old")
            from ntfsrecon.scan import open_case
            db = open_case(case)
            off = db.execute("SELECT r.off FROM rec_volume v JOIN records r ON r.off=v.off WHERE v.vol=? AND v.recno=?",
                             (vol["id"], int(target["recno"]))).fetchone()[0]
            from ntfsrecon import ntfs
            rec = _load(db, off)
            run = next(r for a_ in rec.find(ntfs.ATTR_DATA, "") for r in a_.runs if r.lcn is not None)
            db.close()
            bad = vol["start"] + run.lcn * vol["cluster_size"]
            m = Mapfile(os.path.join(d, "disk.map"), size)
            m.set(0, size, "+")
            m.set(bad, 512, "-")
            m.save()
            shutil.rmtree(case)
            run_all(img, os.path.join(d, "work"), carve_files=False)
            with open(os.path.join(d, "work", "RECOVERED", "VOL1_old.manifest.csv"), encoding="utf-8") as f:
                rows = list(csv.DictReader(f))
            r2 = next(r for r in rows if r["recno"] == target["recno"] and r["seq"] == target["seq"])
            self.assertEqual(r2["status"], "INCOMPLETE")
            self.assertIn("unread_sectors", r2["notes"])
            with open(os.path.join(d, "work", "recon", "analysis.json")) as f:
                an = json.load(f)
            self.assertEqual(an["unread_bytes"], 512)
            del truth
        finally:
            shutil.rmtree(d)


if __name__ == "__main__":
    unittest.main()


class SimulatedWindowsExtract(unittest.TestCase):
    """Windows rules (names, case-insensitive dedupe, 250-char paths) on the real fixtures, on any OS."""

    def test_plain_with_deep_output_dir(self):
        import csv
        import ntfsrecon.extract as EX
        sys.path.insert(0, HERE)
        from test_e2e import evaluate, fixture, run_pipeline
        img, tj = fixture("plain")
        if not os.path.exists(img):
            self.skipTest("fixture yok")
        with open(tj) as f:
            truth = json.load(f)
        saved = (EX.WINDOWS, EX._LONG_OK, EX._win_set_times, EX._win_set_sparse)
        EX.WINDOWS, EX._LONG_OK = True, False
        EX._win_set_times = lambda *a: True
        EX._win_set_sparse = lambda f: None
        d = tempfile.mkdtemp()
        try:
            work = os.path.join(d, "Kullanıcılar", "uzun_bir_klasör_adı_" * 3, "FormatBack", "DISK01")
            _a, _s, rows, out = run_pipeline(img, work)
            res, problems = evaluate(truth, rows)
            self.assertEqual(res["missing"], 0, problems[:10])
            self.assertEqual(res["wrong_ok"], 0, problems[:10])
            self.assertNotIn("ERROR", res["statuses"], problems[:10])
            longest = 0
            for fn in os.listdir(out):
                if fn.endswith(".manifest.csv"):
                    tag = fn[:-len(".manifest.csv")]
                    with open(os.path.join(out, fn), encoding="utf-8") as f:
                        for r in csv.DictReader(f):
                            full = os.path.abspath(os.path.join(out, tag, r["path"]))
                            longest = max(longest, len(full.encode("utf-16-le")) // 2)
                            self.assertTrue(os.path.lexists(full), full)
            self.assertLessEqual(longest, EX.WIN_SHORT_PATH)
        finally:
            EX.WINDOWS, EX._LONG_OK, EX._win_set_times, EX._win_set_sparse = saved
            shutil.rmtree(d)


class ZeroedDataIsNeverOK(unittest.TestCase):
    """A quick format with TRIM (SSD, VHD on SSD, some USB/SMR disks) or a full format leaves zeros where old
    data was. Found on a real Windows 11 test: such files must be ZEROED (all zero) or SUSPECT (partly)."""

    def test_trimmed_files(self):
        import csv
        from ntfsrecon.__main__ import run_all
        from ntfsrecon.scan import scan, open_case
        from ntfsrecon.analyze import analyze
        from ntfsrecon.extract import extract, _load
        from ntfsrecon import ntfs
        src = os.path.join(FIX, "quickformat_same_offset.img")
        d = tempfile.mkdtemp()
        try:
            img = os.path.join(d, "disk.img")
            shutil.copy(src, img)
            case, out = os.path.join(d, "recon"), os.path.join(d, "out0")
            scan(img, case, progress=False)
            analyze(case, verbose=False)
            extract(case, out, verbose=False, dry_run=True)
            with open(os.path.join(out, "VOL1_old.manifest.csv"), encoding="utf-8") as f:
                rows = [r for r in csv.DictReader(f) if r["status"] == "OK" and int(r["size"] or 0) >= 3 * 4096]
            with open(os.path.join(case, "analysis.json")) as f:
                vol = next(v for v in json.load(f)["volumes"] if v["role"] == "old")
            S, C = vol["start"], vol["cluster_size"]
            db = open_case(case)

            def runs_of(r):
                off = db.execute("SELECT r.off FROM rec_volume v JOIN records r ON r.off=v.off "
                                 "WHERE v.vol=? AND v.recno=?", (vol["id"], int(r["recno"]))).fetchone()[0]
                rec = _load(db, off)
                return [x for a_ in rec.find(ntfs.ATTR_DATA, "") for x in a_.runs if x.lcn is not None]
            full, half = rows[0], rows[1]
            tail = next(r for r in rows[2:] if int(r["size"]) % 4096 and r["path"] != half["path"])
            with open(img, "r+b") as f:
                for x in runs_of(full):                       # wipe every cluster of one file
                    f.seek(S + x.lcn * C)
                    f.write(bytes(x.length * C))
                x = runs_of(half)[0]                          # wipe only the first cluster of another
                f.seek(S + x.lcn * C)
                f.write(bytes(C))
                last = runs_of(tail)[-1]                      # and only the LAST, partial cluster of a third
                f.seek(S + (last.lcn + last.length - 1) * C)
                f.write(bytes(C))
            db.close()
            shutil.rmtree(case)
            run_all(img, os.path.join(d, "work"), carve_files=False)
            with open(os.path.join(d, "work", "RECOVERED", "VOL1_old.manifest.csv"), encoding="utf-8") as f:
                got = {(r["recno"], r["seq"]): r for r in csv.DictReader(f)}
            self.assertEqual(got[(full["recno"], full["seq"])]["status"], "ZEROED")
            h = got[(half["recno"], half["seq"])]
            self.assertIn(h["status"], ("SUSPECT", "BAD_SIGNATURE"))
            self.assertIn("zero_clusters:1/", h["notes"])
            tl = got[(tail["recno"], tail["seq"])]
            self.assertNotEqual(tl["status"], "OK", tl)              # found on real Windows: TRIMmed file tails
            self.assertIn("zero_clusters:1/", tl["notes"])
        finally:
            shutil.rmtree(d)


class ImageSurvivesUsbDrop(unittest.TestCase):
    """Found on the real PC: a flaky USB bridge drops the disk for ~7 s. The image step waits for the SAME disk
    (serial + size + first MiB) and continues; a different disk is never accepted."""

    def test_rejoin(self):
        from winsaver import core, ui as U
        from winsaver import windisk as W
        d = tempfile.mkdtemp()
        saved = {k: getattr(W, k) for k in ("disk_by_number", "path_disks", "free_bytes", "WinDiskReader",
                                            "smart_info", "list_disks", "set_offline_readonly")}
        saved_state, saved_wait, saved_sleep = core.STATE_DIR, core.REJOIN_WAIT, core.time.sleep
        disk = FakeDisk(4 << 20, gone_at=4)
        info = dict(number=3, name="Ext", serial="SER1", pserial="SER1", bus="USB", size=disk.size, style="GPT",
                    offline=True, readonly=True, boot=False, system=False, letters=[], volumes=[], model="m",
                    lsector=512, psector=512)
        info["key"] = W.disk_key(info)
        listings = {"n": 0}

        class Reader:
            def __init__(self, n):
                self.size, self.sector_size = disk.size, 512

            def read(self, off, n):
                return disk.read(off, n)

            def close(self):
                pass

        def list_disks():
            listings["n"] += 1
            if listings["n"] == 1:
                return []                                    # still gone
            other = dict(info, number=5, serial="OTHER", pserial="OTHER", key="OTHER|1")
            disk.gone_at = None
            return [other, dict(info, number=7)]             # back, with a new number, next to another disk

        class Quiet:
            def __getattr__(self, k):
                return lambda *a, **kw: None
        try:
            core.set_state_dir(os.path.join(d, "state"))
            core.save_state({"sources": [info["key"]], "safe": [], "protect": True})
            W.disk_by_number = lambda n: dict(info)
            W.path_disks = lambda p: [9]
            W.free_bytes = lambda p: 1 << 40
            W.WinDiskReader = Reader
            W.smart_info = lambda n: {}
            W.list_disks = list_disks
            W.set_offline_readonly = lambda n: None
            core.time.sleep = lambda s: None
            U.set_ui(Quiet())
            self.assertEqual(core.cmd_image(3, d, "CASE", yes=True, devam=True), "done")
            self.assertEqual(_rb(os.path.join(d, "CASE", "disk.img")), disk.data)
            self.assertGreaterEqual(listings["n"], 2)
        finally:
            for k, v in saved.items():
                setattr(W, k, v)
            core.set_state_dir(saved_state)
            core.REJOIN_WAIT, core.time.sleep = saved_wait, saved_sleep
            U.set_ui(U.ConsoleUI())
            for root, _dirs, files in os.walk(d):
                for fn in files:
                    os.chmod(os.path.join(root, fn), 0o644)
            shutil.rmtree(d)


class Restatus(unittest.TestCase):
    """Files from an MFT fragment with a guessed volume start are never OK, also in earlier outputs."""

    def test_restatus_existing_out(self):
        import csv
        from ntfsrecon.extract import FIELDS
        from ntfsrecon.restatus import restatus
        from ntfsrecon import validate as V
        d = tempfile.mkdtemp()
        try:
            rows = [dict(status="OK", path="a/x.jpg", size="100", is_dir="0", notes="geometry_unconfirmed"),
                    dict(status="OK", path="a/y.jpg", size="50", is_dir="0", notes=""),
                    dict(status="SUSPECT", path="a/z.jpg", size="7", is_dir="0", notes="geometry_unconfirmed")]
            live = [dict(status="SUSPECT", path="g/game.iso", size="1000", is_dir="0", notes="zero_clusters:5/9"),
                    dict(status="SUSPECT", path="g/other.bin", size="3", is_dir="0", notes="new_deleted")]
            with open(os.path.join(d, "VOL2_current.manifest.csv"), "w", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(f, FIELDS, extrasaction="ignore")
                w.writeheader()
                w.writerows(live)
            with open(os.path.join(d, "VOL3_old.manifest.csv"), "w", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(f, FIELDS, extrasaction="ignore")
                w.writeheader()
                w.writerows(rows)
            with open(os.path.join(d, "summary.json"), "w") as f:
                json.dump({"VOL3_old": {"OK": 2, "SUSPECT": 1, "bytes_ok": 150}}, f)
            with open(os.path.join(d, "validation.csv"), "w", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(f, V.VFIELDS)
                w.writeheader()
                w.writerow(dict(source="named", path="VOL3_old/a/x.jpg", ext="jpg", size="100",
                                manifest_status="OK", check="ok", detail="", checker="jpeg"))
            self.assertEqual(restatus(d, log=lambda m: None), {"VOL2_current": 1, "VOL3_old": 1})
            with open(os.path.join(d, "VOL2_current.manifest.csv"), encoding="utf-8") as f:
                self.assertEqual({r["path"]: r["status"] for r in csv.DictReader(f)},
                                 {"g/game.iso": "OK", "g/other.bin": "SUSPECT"})
            with open(os.path.join(d, "VOL3_old.manifest.csv"), encoding="utf-8") as f:
                got = {r["path"]: r["status"] for r in csv.DictReader(f)}
            self.assertEqual(got, {"a/x.jpg": "SUSPECT", "a/y.jpg": "OK", "a/z.jpg": "SUSPECT"})
            with open(os.path.join(d, "summary.json")) as f:
                s = json.load(f)["VOL3_old"]
            self.assertEqual((s["OK"], s["SUSPECT"], s["bytes_ok"]), (1, 2, 50))
            with open(os.path.join(d, "validation.csv"), encoding="utf-8") as f:
                self.assertEqual(next(csv.DictReader(f))["manifest_status"], "SUSPECT")
            self.assertEqual(restatus(d, log=lambda m: None), {})            # idempotent
        finally:
            shutil.rmtree(d)


class GeometryFromCarvedFiles(unittest.TestCase):
    """Found on a real disk: old volumes whose start analyze can only guess. Carved files (same type + size)
    reveal the start; analyze then uses it (source "carved") and the old files are written again."""

    def test_regeom_and_reextract(self):
        import csv
        from ntfsrecon.__main__ import _reextract_old
        from ntfsrecon.analyze import analyze
        from ntfsrecon.extract import extract
        from ntfsrecon.regeom import regeom, load_overrides
        from ntfsrecon.scan import scan, open_case
        from ntfsrecon import ntfs
        d = tempfile.mkdtemp()
        try:
            img = os.path.join(d, "disk.img")
            shutil.copy(os.path.join(FIX, "windows_installed.img"), img)
            case, out = os.path.join(d, "recon"), os.path.join(d, "out")
            scan(img, case, progress=False)
            analyze(case, verbose=False)
            extract(case, out, verbose=False)
            with open(os.path.join(case, "analysis.json")) as f:
                a = json.load(f)
            vol = next(v for v in a["volumes"] if v["role"] == "old")
            S, C = vol["start"], vol["cluster_size"]
            # fake PhotoRec output: the true offsets of some old files
            db = open_case(case)
            carved = []
            for off, raw in db.execute("SELECT r.off, r.raw FROM rec_volume v JOIN records r ON r.off=v.off "
                                       "WHERE v.vol=?", (vol["id"],)):
                rec = ntfs.parse_mft_record(raw, off)
                fns = rec and [x for x in rec.file_names() if x.namespace != ntfs.NS_DOS]
                data = rec and [x for x in rec.find(ntfs.ATTR_DATA, "") if not x.resident and x.start_vcn == 0]
                if not fns or not data or data[0].real_size < 4096:
                    continue
                run = next((r for r in data[0].runs if r.lcn is not None and r.vcn == 0), None)
                if run:
                    carved.append(dict(status="KEPT", path="", ext=os.path.splitext(fns[0].name)[1].lstrip("."),
                                       size=data[0].real_size, offset=S + run.lcn * C))
            db.close()
            self.assertGreater(len(carved), 20)
            with open(os.path.join(out, "CARVED.manifest.csv"), "w", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(f, ["status", "path", "ext", "size", "offset", "sha256", "photorec_name", "note"],
                                   extrasaction="ignore")
                w.writeheader()
                w.writerows(carved)
            # pretend analyze had only guessed this volume's start
            for fr in vol["fragments"]:
                fr["source"] = "range"
            with open(os.path.join(case, "analysis.json"), "w") as f:
                json.dump(a, f)
            got = regeom(case, out, log=lambda m: None)
            self.assertTrue(got)
            self.assertEqual({tuple(x) for x in load_overrides(case).values()}, {(S, C)})
            self.assertEqual(regeom(case, out, log=lambda m: None), {})        # unchanged -> nothing to redo
            analyze(case, verbose=False)
            with open(os.path.join(case, "analysis.json")) as f:
                a2 = json.load(f)
            v2 = next(v for v in a2["volumes"] if v["role"] == "old")
            self.assertEqual((v2["start"], v2["cluster_size"]), (S, C))
            self.assertIn("carved", v2["geometry_source"])
            _reextract_old(case, out, include_deleted=False)
            with open(os.path.join(out, f"VOL{v2['id']}_old.manifest.csv"), encoding="utf-8") as f:
                rows = list(csv.DictReader(f))
            self.assertTrue(any(r["status"] == "OK" for r in rows))
            self.assertFalse(any("geometry_unconfirmed" in r["notes"] for r in rows))
        finally:
            shutil.rmtree(d)


class CollectJpegs(unittest.TestCase):
    """Every recovered JPEG (named, orphans, carved) gathered in OUT/JPG by trust, as hard links."""

    def test_collect(self):
        import csv
        from ntfsrecon.collect import collect
        from ntfsrecon.extract import FIELDS
        os.environ["FORMATBACK_LANG"] = "en"
        d = tempfile.mkdtemp()
        try:
            def mk(rel, data=b"\xff\xd8\xff\xe0data"):
                p = os.path.join(d, *rel.split("/"))
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p, "wb") as f:
                    f.write(data)
            mk("VOL6_old/Users/Ali/a.jpg")
            mk("VOL6_old/$ORPHANS/$DIR_77/b.JPG")
            mk("VOL6_old/x/c.jpg")
            mk("VOL6_old/x/doc.pdf", b"%PDF")
            mk("VOL2_current/p/a.jpg")
            mk("CARVED/jpg/f123.jpg")
            rows = [dict(status="OK", path="Users/Ali/a.jpg", is_dir="0", si_modified="2014-07-12T10:00:00Z"),
                    dict(status="SUSPECT", path="$ORPHANS/$DIR_77/b.JPG", is_dir="0", si_modified="2013-01-02T00:00:00Z"),
                    dict(status="OVERWRITTEN", path="x/c.jpg", is_dir="0"),
                    dict(status="OK", path="x/doc.pdf", is_dir="0")]
            for tag, rr in (("VOL6_old", rows), ("VOL2_current", [dict(status="OK", path="p/a.jpg", is_dir="0",
                                                                      si_modified="2025-12-01T00:00:00Z")])):
                with open(os.path.join(d, f"{tag}.manifest.csv"), "w", newline="", encoding="utf-8") as f:
                    w = csv.DictWriter(f, FIELDS, extrasaction="ignore")
                    w.writeheader()
                    w.writerows(rr)
            with open(os.path.join(d, "CARVED.manifest.csv"), "w", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(f, ["status", "path", "ext", "size", "offset"])
                w.writeheader()
                w.writerow(dict(status="KEPT", path="CARVED/jpg/f123.jpg", ext="jpg", size=10, offset=0))
            got = collect(d, log=lambda m: None)
            J = os.path.join(d, "JPG")
            self.assertTrue(os.path.isfile(os.path.join(J, "good", "old", "2014-07-12_a.jpg")))
            self.assertTrue(os.path.isfile(os.path.join(J, "check", "old", "2013-01-02_b.JPG")))
            self.assertTrue(os.path.isfile(os.path.join(J, "damaged", "old", "undated_c.jpg")))
            self.assertTrue(os.path.isfile(os.path.join(J, "good", "current", "2025-12-01_a.jpg")))
            self.assertTrue(os.path.isfile(os.path.join(J, "carved", "f123.jpg")))
            self.assertEqual(sum(got.values()), 5)
            src = os.path.join(d, "VOL6_old", "Users", "Ali", "a.jpg")
            self.assertTrue(os.path.samefile(src, os.path.join(J, "good", "old", "2014-07-12_a.jpg")))  # no copy
            collect(d, log=lambda m: None)                       # rebuilt, originals untouched
            self.assertTrue(os.path.isfile(src))
        finally:
            os.environ.pop("FORMATBACK_LANG", None)
            shutil.rmtree(d)


class OldNames(unittest.TestCase):
    """Version 1.35 and older wrote Turkish names. Old state is renamed once; old cases stay readable; an old
    case is never silently recovered again into a second folder."""

    def test_state_dir_migrates(self):
        from winsaver import core
        d = tempfile.mkdtemp(prefix="ds-old-")
        old = core.STATE_DIR
        try:
            with open(os.path.join(d, "durum.json"), "w", encoding="utf-8") as f:
                json.dump({"protect": True}, f)
            os.makedirs(os.path.join(d, "silme"))
            core.set_state_dir(d)
            self.assertTrue(os.path.isfile(os.path.join(d, "state.json")))
            self.assertTrue(os.path.isdir(os.path.join(d, "erase")))
            self.assertFalse(os.path.exists(os.path.join(d, "durum.json")))
            self.assertEqual(core.load_state(), {"protect": True})
        finally:
            core.set_state_dir(old)
            shutil.rmtree(d)

    def test_old_case_results(self):
        from winsaver import core
        d = tempfile.mkdtemp(prefix="ds-case-")
        try:
            self.assertEqual(core.results_dir(d), (os.path.join(d, "RECOVERED"), "REPORT.html"))
            os.makedirs(os.path.join(d, "KURTARILAN"))
            self.assertEqual(core.results_dir(d), (os.path.join(d, "KURTARILAN"), "RAPOR.html"))
        finally:
            shutil.rmtree(d)

    def test_engine_refuses_old_case(self):
        from ntfsrecon import __main__ as M
        d = tempfile.mkdtemp(prefix="ds-case-")
        try:
            os.makedirs(os.path.join(d, "KURTARILAN"))
            with self.assertRaises(SystemExit):
                M._run_all(os.path.join(d, "disk.img"), d, False, False, None, None)
            self.assertFalse(os.path.exists(os.path.join(d, "RECOVERED")))
        finally:
            shutil.rmtree(d)


class Results(unittest.TestCase):
    """The results view: counts by kind, years, a spread of photos; old (Turkish) cases too."""

    def make(self, d, legacy):
        from winsaver import core
        sel = os.path.join(d, "DISK01", "KURTARILAN" if legacy else "RECOVERED", "SECILMISLER" if legacy else "SELECTED")
        os.makedirs(sel)
        with open(os.path.join(d, "DISK01", "source_id.txt"), "w") as f:
            f.write("identity=SER1|1000\nimage_sha256=x\n")
        ph, vi = ("Fotograf", "Video") if legacy else ("Photos", "Video")
        cam = "Kamera" if legacy else "Camera"
        with open(os.path.join(sel, "summary.json"), "w") as f:
            json.dump({ph: 50, vi: 2, ("Ses" if legacy else "Audio"): 1, f"{ph}_{cam}": 40, f"{vi}_{cam}": 2}, f)
        with open(os.path.join(sel, "LISTE.csv" if legacy else "LIST.csv"), "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["file", "source", "year", "size", "x"])
            for i in range(50):
                w.writerow([f"{ph}/{cam}/{2010 + i % 5}/IMG_{i}.jpg", "VOL1/x", str(2010 + i % 5), "1000", ""])
            w.writerow([f"{ph}/Partial/2012/cut.jpg", "VOL1/y", "2012", "10", ""])
            w.writerow([f"{vi}/{cam}/2013/v.mp4", "VOL1/z", "2013", "5000", ""])
        return core

    def test_results(self):
        from winsaver import core
        for legacy in (False, True):
            d = tempfile.mkdtemp(prefix="ds-res-")
            old = core.load_state
            try:
                self.make(d, legacy)
                core.load_state = lambda: {"target_path": d}
                r = core.case_results("DISK01", max_photos=12)
                self.assertEqual(r["kinds"]["photos"], 50)
                self.assertEqual(r["camera"], 42)
                self.assertEqual(len(r["photos"]), 12)
                self.assertFalse(any("Partial" in p for p in r["photos"]))
                self.assertTrue(r["photos"][0].startswith("SECILMISLER/" if legacy else "SELECTED/"))
                self.assertEqual(sorted(r["years"]), ["2010", "2011", "2012", "2013", "2014"])
                self.assertEqual(r["years"]["2013"]["video"], 1)
                self.assertIsNone(core.case_results("NOPE"))
            finally:
                core.load_state = old
                shutil.rmtree(d)
