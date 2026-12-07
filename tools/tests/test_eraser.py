"""Secure erase engine and its guardrails: a disk is only called CLEARED when every sector was written AND read
back as zero; failures, stops and disks that ignore writes never are. Runs on plain files; touches no disk."""
import json
import os
import random
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

from winsaver import core, erase_report as R, eraser as E  # noqa: E402
from winsaver.eraser import DiskIOError  # noqa: E402

SS = 512


class Dev:
    """A file disk with faults: sectors that refuse writes, sectors that silently keep their data, unreadable
    sectors, a drop-off after N writes, or a disk that ignores every write."""

    def __init__(self, path, ss=SS, bad_write=(), sticky=(), bad_read=(), gone_after=None, ignore=False,
                 fatal=False):
        self.f = E.FileDevice(path, ss)
        self.size, self.sector_size = self.f.size, ss
        self.bad_write, self.sticky, self.bad_read = set(bad_write), set(sticky), set(bad_read)
        self.gone_after, self.ignore, self.fatal = gone_after, ignore, fatal
        self.writes = 0

    def _secs(self, off, n):
        return set(range(off // self.sector_size, (off + n) // self.sector_size))

    def write(self, off, data):
        if self.fatal:
            raise DiskIOError("fatal", 19, "write protect")
        self.writes += 1
        if self.gone_after is not None and self.writes > self.gone_after:
            raise DiskIOError("gone", 1167, "device gone")
        if self._secs(off, len(data)) & self.bad_write:
            raise DiskIOError("bad", 29, "write fault")
        if self.ignore:
            return
        keep = self._secs(off, len(data)) & self.sticky
        if not keep:
            return self.f.write(off, data)
        for i in range(0, len(data), self.sector_size):
            if (off + i) // self.sector_size not in keep:
                self.f.write(off + i, data[i:i + self.sector_size])

    def read(self, off, n):
        if self._secs(off, n) & self.bad_read:
            raise DiskIOError("bad", 23, "CRC")
        return self.f.read(off, n)

    def close(self):
        self.f.close()


class Engine(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="erase_")
        self.img = os.path.join(self.d, "disk.img")
        self.size = 9 * E.CHUNK + 7 * SS                 # not a multiple of the chunk
        with open(self.img, "wb") as f:
            f.write(random.Random(1).randbytes(self.size))
        self.state = os.path.join(self.d, "st", "erase.json")
        self._chunk = E.CHUNK

    def tearDown(self):
        shutil.rmtree(self.d)

    def er(self, dev, **kw):
        return E.Eraser(dev, self.state, "SER123|%d" % dev.size, log=lambda *a: None, **kw)

    def all_zero(self):
        with open(self.img, "rb") as f:
            b = f.read()
        return b.count(0) == len(b)

    def test_clean_erase(self):
        dev = Dev(self.img)
        er = self.er(dev)
        self.assertEqual(er.run(), "done")
        self.assertEqual(er.status(), E.CLEARED)
        self.assertTrue(self.all_zero())
        s = er.summary()
        self.assertEqual((s["written"], s["verified"]), (self.size, self.size))
        self.assertEqual(s["samples"]["count"], s["samples"]["with_data"])     # random data everywhere before
        with open(self.state, encoding="utf-8") as f:
            self.assertTrue(json.load(f)["finished"])
        dev.close()

    def test_stop_and_resume(self):
        dev = Dev(self.img)
        er = self.er(dev, should_stop=lambda: dev.writes >= 3)       # after the samples and 3 chunks
        self.assertEqual(er.run(), "stopped")
        self.assertEqual(er.status(), E.INCOMPLETE)
        self.assertGreater(er.st["write_pos"], 0)
        self.assertLess(er.st["write_pos"], self.size)
        self.assertFalse(self.all_zero())
        er2 = self.er(dev)
        self.assertEqual(er2.st["resumes"], 1)
        self.assertEqual(er2.run(), "done")
        self.assertEqual(er2.status(), E.CLEARED)
        self.assertTrue(self.all_zero())
        dev.close()

    def test_unwritable_sectors_ask_then_partial(self):
        dev = Dev(self.img, bad_write={5000, 5001, 20000})
        er = self.er(dev)
        self.assertEqual(er.run(), "need_confirm")
        self.assertEqual(er.status(), E.INCOMPLETE)
        self.assertEqual(er.run(confirmed=True), "done")
        self.assertEqual(er.status(), E.PARTIAL)
        self.assertEqual(er.st["write_errors"], [[5000 * SS, 2 * SS], [20000 * SS, SS]])
        dev.close()

    def test_sectors_that_keep_their_data(self):
        dev = Dev(self.img, sticky={123, 70000})         # the disk says OK but the data stays
        er = self.er(dev)
        self.assertEqual(er.run(), "done")
        self.assertEqual(er.status(), E.PARTIAL)
        self.assertEqual(er.st["verify_nonzero"], [[123 * SS, SS], [70000 * SS, SS]])
        dev.close()

    def test_disk_that_ignores_writes(self):
        dev = Dev(self.img, ignore=True)
        er = self.er(dev)
        self.assertEqual(er.run(), "done")
        self.assertEqual(er.status(), E.FAILED)
        dev.close()

    def test_unreadable_at_check(self):
        dev = Dev(self.img)
        er = self.er(dev)
        er.run()
        dev.bad_read = {4242}
        er2 = E.Eraser(dev, self.state + ".2", "SER123|x", log=lambda *a: None)
        self.assertEqual(er2.run(), "done")
        self.assertEqual(er2.status(), E.PARTIAL)
        self.assertEqual(er2.st["verify_unreadable"], [[4242 * SS, SS]])
        dev.close()

    def test_gone_resumes(self):
        dev = Dev(self.img, gone_after=3)
        er = self.er(dev)
        self.assertEqual(er.run(), "gone")
        pos = er.st["write_pos"]
        self.assertEqual(pos, 3 * E.CHUNK)
        dev.gone_after = None
        er2 = self.er(dev)
        self.assertEqual(er2.st["write_pos"], pos)
        self.assertEqual(er2.run(), "done")
        self.assertEqual(er2.status(), E.CLEARED)
        dev.close()

    def test_write_protected_is_an_error(self):
        dev = Dev(self.img, fatal=True)
        with self.assertRaises(RuntimeError):
            self.er(dev).run()
        dev.close()

    def test_4k_sectors(self):
        dev = Dev(self.img, ss=4096, sticky=set())
        dev.size = self.size - self.size % 4096
        er = E.Eraser(dev, self.state, "4K|1", log=lambda *a: None)
        self.assertEqual(er.run(), "done")
        self.assertEqual(er.status(), E.CLEARED)
        dev.close()

    def test_other_disk_state_is_not_reused(self):
        dev = Dev(self.img)
        er = self.er(dev, should_stop=lambda: er.st["samples"] is not None)
        self.assertEqual(er.run(), "stopped")
        other = E.Eraser(dev, self.state, "OTHER|1", log=lambda *a: None)
        self.assertEqual(other.st["resumes"], 0)
        self.assertEqual(other.st["write_pos"], 0)
        dev.close()


def disk(number, serial, **kw):
    d = dict(number=number, name="Disk", serial=serial, pserial=serial, bus="SATA", media="HDD", size=500 << 30,
             style="MBR", offline=True, readonly=True, boot=False, system=False, letters=[], volumes=[],
             model="Disk", lsector=512, psector=4096, uniqueid=serial)
    d.update(kw)
    d["key"] = f"{d['serial']}|{d['size']}"
    return d


class Guards(unittest.TestCase):
    def test_word_bound_to_serial(self):
        self.assertEqual(core.erase_word(disk(3, "WD-WCC4N0123A7F")), "ERASE-3A7F")
        self.assertEqual(core.erase_word(disk(3, "  zx91-qa27 ")), "ERASE-QA27")
        self.assertIsNone(core.erase_word(disk(3, "")))
        self.assertIsNone(core.erase_word(disk(3, "A-1")))

    def test_refusals(self):
        st = dict(protect=True, target_key="TGT1|1", pool_members=["POOL1|%d" % (500 << 30)],
                  safe=["MINE1|%d" % (500 << 30)], sources=["SRC01|%d" % (500 << 30)])
        cases = [dict(name="DISK05", identity="HALF1|%d" % (500 << 30), image_done=False),
                 dict(name="DISK06", identity="SRC01|%d" % (500 << 30), image_done=True)]
        ok = disk(5, "SRC01")
        self.assertEqual(core.erase_refusals(ok, st, cases, set()), [])
        self.assertEqual(core.erase_refusals(disk(6, "NEW01"), st, cases, set()), [])          # unknown, offline
        bad = [disk(0, "SYS01", boot=True, system=True, letters=["C"], offline=False),
               disk(1, "TGT1", size=1), disk(2, "POOL1"), disk(3, "MINE1"), disk(4, "ONLINE", offline=False),
               disk(7, ""), disk(8, "HALF1"), disk(9, "VIRT1", bus="Spaces"), disk(10, "OTHER")]
        for d in bad:
            prot = {10} if d["number"] == 10 else set()
            self.assertTrue(core.erase_refusals(d, st, cases, prot), d["serial"])

    def test_release_only_erased_or_imaged(self):
        d = tempfile.mkdtemp(prefix="rel_")
        old = core.STATE_DIR
        try:
            core.set_state_dir(d)
            st = dict(protect=True, target_key="TGT1|1", pool_members=[], safe=[], sources=[])
            cases = [dict(name="DISK05", identity="HALF1|%d" % (500 << 30), image_done=False),
                     dict(name="DISK06", identity="DONE1|%d" % (500 << 30), image_done=True)]
            self.assertEqual(core.release_kind(disk(6, "DONE1"), st, cases)[0], "imaged")
            self.assertIsNone(core.release_kind(disk(5, "HALF1"), st, cases)[0])      # still to recover
            self.assertIsNone(core.release_kind(disk(7, "NEW01"), st, cases)[0])      # never seen: may be a source
            self.assertIsNone(core.release_kind(disk(0, "SYS1", boot=True, system=True), st, cases)[0])
            self.assertIsNone(core.release_kind(disk(1, "TGT1", size=1), st, cases)[0])
            self.assertIsNone(core.release_kind(disk(9, "ERS1"), st, cases, {9})[0])  # holds this program
            er = disk(8, "ERS1")
            p = core._erase_state_path(er)
            os.makedirs(os.path.dirname(p))
            with open(p, "w", encoding="utf-8") as f:
                json.dump(dict(identity="ERS1|%d" % er["size"], finished=None), f)
            self.assertIsNone(core.release_kind(er, st, cases)[0])                  # erase not finished
            with open(p, "w", encoding="utf-8") as f:
                json.dump(dict(identity="ERS1|%d" % er["size"], finished="2026-12-04T20:25:40"), f)
            self.assertEqual(core.release_kind(er, st, cases)[0], "erased")
            # a released disk is left alone by protection, and shows as such
            st["released"] = [er["key"]]
            self.assertTrue(core.ours(dict(er, offline=False, readonly=False), st))
            self.assertEqual(core.roles(er, st), ["released"])
        finally:
            core.set_state_dir(old)
            shutil.rmtree(d)

    def test_smart_entry_matching(self):
        ents = [dict(instance=r"SCSI\Disk&Ven_ST1000DM&Prod_003-1ER162\4&1&0&000100_0", data=[1]),
                dict(instance=r"SCSI\Disk&Ven_TOSHIBA&Prod_MQ04ABF100\4&1&0&000200_0", data=[2]),
                dict(instance=r"SCSI\Disk&Ven_&Prod_ST9120822AS\4&1&0&000300_0", data=[3])]
        pick = lambda model: [e["data"][0] for e in core.smart_entries_for(dict(model=model), ents)]  # noqa: E731
        self.assertEqual(pick("ST1000DM003-1ER162"), [1])
        self.assertEqual(pick("TOSHIBA MQ04ABF100"), [2])
        self.assertEqual(pick("ST9120822AS"), [3])
        self.assertEqual(pick("WDC WD10EZEX-08WN4A0"), [])
        twins = ents + [dict(instance=r"SCSI\Disk&Ven_TOSHIBA&Prod_MQ04ABF100\4&1&0&000400_0", data=[4])]
        self.assertEqual([e["data"][0] for e in core.smart_entries_for(dict(model="TOSHIBA MQ04ABF100"), twins)], [])

    def test_vhd_footer(self):
        f = core.vhd_footer(64 << 20)
        self.assertEqual((len(f), f[:8], f[60:64]), (512, b"conectix", b"\x00\x00\x00\x02"))   # fixed disk
        self.assertEqual(int.from_bytes(f[48:56], "big"), 64 << 20)
        self.assertEqual((int.from_bytes(f[56:58], "big"), f[58], f[59]), (963, 8, 17))         # spec CHS algorithm
        z = bytearray(f)
        z[64:68] = bytes(4)
        self.assertEqual(int.from_bytes(f[64:68], "big"), (~sum(z)) & 0xFFFFFFFF)

    def test_media_kind_and_levels(self):
        self.assertEqual(R.media_kind(disk(1, "a")), "hdd")
        self.assertEqual(R.media_kind(disk(1, "a", bus="NVMe", media="SSD")), "nvme")
        self.assertEqual(R.media_kind(disk(1, "a", media="SSD")), "ssd")
        self.assertEqual(R.media_kind(disk(1, "a", bus="USB", media="Unspecified", size=32 << 30)), "usb_flash")
        self.assertEqual(R.media_kind(disk(1, "a", bus="SD", media="Unspecified")), "sd")
        self.assertEqual(R.level("hdd", "CLEARED")[0], "Clear (NIST SP 800-88 Rev. 2)")
        for k in R.KINDS:
            self.assertNotEqual(R.level(k, "PARTIAL")[0], R.level("hdd", "CLEARED")[0])

    def test_report_files(self):
        d = tempfile.mkdtemp(prefix="erep_")
        try:
            summ = dict(status="CLEARED", size=1 << 30, sector=512, started="2026-12-04T10:00:00", started_utc=None,
                        finished="2026-12-04T11:00:00", finished_utc=None, seconds=3600, resumes=0, written=1 << 30,
                        write_error_bytes=0, write_errors=[], verified=1 << 30, nonzero_bytes=0, nonzero=[],
                        unreadable_bytes=0, unreadable=[], samples=dict(count=1024, with_data=700, unreadable=0))
            rep = R.build(disk(3, "ZX91QA27", model="Example HDD 1TB"), "hdd", summ, dict(pending=0), "1.34", "DISK03")
            p = R.write(rep, d)
            with open(p["html"], encoding="utf-8") as f:
                full = f.read()
            with open(p["masked"], encoding="utf-8") as f:
                masked = f.read()
            self.assertIn("ZX91QA27", full)
            self.assertNotIn("ZX91QA27", masked)
            self.assertIn("QA27", masked)
            self.assertNotIn("DISK03", masked)
            with open(p["json"], encoding="utf-8") as f:
                self.assertEqual(json.load(f)["result"]["status"], "CLEARED")
        finally:
            shutil.rmtree(d)


if __name__ == "__main__":
    unittest.main()
