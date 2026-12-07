import os
import struct
import tempfile
import unittest
import zlib

from ntfsrecon import thumbs


def _png(w=4, h=4):
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
    raw = b"".join(b"\0" + os.urandom(w * 3) for _ in range(h))
    return (thumbs.PNG_SIG + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"tEXt", b"c\0" + b"x" * 300) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


def _jpeg(n=600):
    return b"\xff\xd8\xff\xe0" + os.urandom(n).replace(b"\xff", b"\x00") + b"\xff\xd9"


class ThumbcacheExtract(unittest.TestCase):
    def test_pulls_images_out_of_a_cache_blob(self):
        j1, j2, p = _jpeg(), _jpeg(900), _png()
        blob = (b"CMMM" + b"\0" * 60 + j1 + b"CMMM" + b"\0" * 60 + p + b"CMMM" + j2 + b"CMMM" + j1
                + b"\xff\xd8\xff\x00junk" + b"\0" * 5000)
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "Explorer")
            os.makedirs(src)
            with open(os.path.join(src, "thumbcache_256.db"), "wb") as f:
                f.write(blob)
            with open(os.path.join(src, "other.db"), "wb") as f:
                f.write(blob)
            out = os.path.join(d, "out")
            res = thumbs.extract(src, out, log=lambda *_: None)
            self.assertEqual(len(res), 1)
            c = next(iter(res.values()))
            self.assertEqual((c["jpg"], c["png"]), (2, 1))        # duplicate j1 written once
            got = sorted(open(os.path.join(r, f), "rb").read()
                         for r, _, fs in os.walk(out) for f in fs)
            self.assertEqual(got, sorted([j1, j2, p]))
            with open(os.path.join(src, "thumbcache_256.db"), "rb") as f:
                self.assertEqual(f.read(), blob)                  # source untouched


if __name__ == "__main__":
    unittest.main()
