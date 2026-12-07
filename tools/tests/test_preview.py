"""Quick look before imaging (ntfsrecon/preview.py): bounded, aligned, read-only reads; sensible counts."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from ntfsrecon.preview import MIB, preview  # noqa: E402

FIX = os.path.join(os.path.dirname(__file__), "fixtures")


class Reads:
    def __init__(self, path):
        self.f = open(path, "rb")
        self.size = os.path.getsize(path)
        self.calls = []

    def __call__(self, off, n):
        assert off % 512 == 0 and n % 512 == 0 and n <= MIB, (off, n)
        self.calls.append((off, n))
        self.f.seek(off)
        return self.f.read(n)

    def close(self):
        self.f.close()


@unittest.skipUnless(os.path.exists(os.path.join(FIX, "windows_installed.img")), "fixtures not built")
class Preview(unittest.TestCase):
    def test_windows_disk(self):
        r = Reads(os.path.join(FIX, "windows_installed.img"))
        try:
            res = preview(r, r.size, budget=16 * MIB)
        finally:
            r.close()
        self.assertLessEqual(res["read"], 16 * MIB)
        self.assertEqual(res["read"], sum(n for _o, n in r.calls))
        self.assertTrue(res["windows"])
        self.assertEqual(res["verdict"], "worth")
        self.assertGreater(res["kinds"].get("photo", 0), 0)
        self.assertTrue(all(1995 <= y <= 2035 for y in res["years"]))
        self.assertTrue(res["examples"])

    def test_quick_formatted_disk(self):
        r = Reads(os.path.join(FIX, "quickformat_same_offset.img"))
        try:
            res = preview(r, r.size, budget=8 * MIB)
        finally:
            r.close()
        self.assertEqual(res["partitions"][0]["fs"], "NTFS")
        self.assertGreater(res["records"], 50)

    def test_empty_disk(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.truncate(256 * MIB)
        r = Reads(f.name)
        try:
            res = preview(r, r.size, budget=32 * MIB)
        finally:
            r.close()
            os.unlink(f.name)
        self.assertEqual((res["records"], res["verdict"]), (0, "empty"))
        self.assertGreaterEqual(res["samples"], 30)

    def test_stop(self):
        r = Reads(os.path.join(FIX, "plain.img"))
        try:
            res = preview(r, r.size, budget=32 * MIB, should_stop=lambda: True)
        finally:
            r.close()
        self.assertEqual(res["samples"], 0)


@unittest.skipUnless(os.path.exists(os.path.join(FIX, "plain.img")), "fixtures not built")
class WeakDisk(unittest.TestCase):
    def test_bad_reads_are_skipped_and_counted(self):
        r = Reads(os.path.join(FIX, "plain.img"))

        class Bad(Exception):
            kind = "bad"

        def read(off, n):
            if (off // MIB) % 3 == 1:
                raise Bad("CRC")
            return r(off, n)
        try:
            res = preview(read, r.size, budget=32 * MIB)
        finally:
            r.close()
        self.assertGreater(res["unreadable"], 0)
        self.assertGreater(res["records"], 0)

    def test_gone_stops(self):
        class Gone(Exception):
            kind = "gone"

        def read(off, n):
            raise Gone("device gone")
        with self.assertRaises(Gone):
            preview(read, 64 * MIB, budget=8 * MIB)


if __name__ == "__main__":
    unittest.main()
