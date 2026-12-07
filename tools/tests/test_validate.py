"""Unit tests for ntfsrecon.validate: every checker gets a tiny valid sample built in code, then broken variants.

Run:  python3 -m unittest tests.test_validate -v      (from tools/)
"""
import csv
import io
import json
import os
import random
import shutil
import struct
import sys
import tempfile
import unittest
from unittest import mock
import zipfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

from ntfsrecon import validate as V  # noqa: E402

RNG = random.Random(1234)


# --------------------------------------------------------------------------- sample builders

def jpeg() -> bytes:
    """Decodable 8x8 grey baseline JPEG (single-code Huffman tables, one block: DC diff 0 + EOB)."""
    app0 = b"\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    dqt = b"\xff\xdb\x00\x43\x00" + bytes([1] * 64)
    sof = b"\xff\xc0\x00\x0b\x08\x00\x08\x00\x08\x01\x01\x11\x00"
    dht_dc = b"\xff\xc4\x00\x14\x00" + bytes([1] + [0] * 15) + b"\x00"
    dht_ac = b"\xff\xc4\x00\x14\x10" + bytes([1] + [0] * 15) + b"\x00"
    sos = b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00"
    return b"\xff\xd8" + app0 + dqt + sof + dht_dc + dht_ac + sos + b"\x3f\x3f\x3f\x3f" + b"\xff\xd9"


def png() -> bytes:
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
    ihdr = struct.pack(">IIBBBBB", 2, 2, 8, 0, 0, 0, 0)
    raw = b"\x00\x10\x20\x00\x30\x40"
    return V.PNG_SIG + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")


GIF = bytes.fromhex("474946383961010001008000000000" "00ffffff21f90401000000002c00000000010001000002024401003b")


def bmp() -> bytes:
    pix = bytes(range(16))                                       # 2x2, 24 bpp, rows padded to 8 bytes
    dib = struct.pack("<IiiHHIIiiII", 40, 2, 2, 1, 24, 0, len(pix), 2835, 2835, 0, 0)
    return b"BM" + struct.pack("<IHHI", 14 + 40 + len(pix), 0, 0, 54) + dib + pix


def tiff() -> bytes:
    entries = [(256, 3, 1, 2), (257, 3, 1, 2), (258, 3, 1, 8), (259, 3, 1, 1), (262, 3, 1, 1),
               (273, 4, 1, 0), (278, 3, 1, 2), (279, 4, 1, 4)]
    data_off = 8 + 2 + len(entries) * 12 + 4
    ifd = struct.pack("<H", len(entries))
    for tag, typ, cnt, val in entries:
        if tag == 273:
            val = data_off
        ifd += struct.pack("<HHI", tag, typ, cnt) + (struct.pack("<HH", val, 0) if typ == 3 else struct.pack("<I", val))
    return b"II*\x00" + struct.pack("<I", 8) + ifd + struct.pack("<I", 0) + b"\x00\x40\x80\xff"


def pdf(objs=None) -> bytes:
    objs = objs or [b"<< /Type /Catalog /Pages 2 0 R >>",
                    b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                    b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>"]
    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offs = []
    for i, o in enumerate(objs, 1):
        offs.append(len(out))
        out += b"%d 0 obj\n" % i + o + b"\nendobj\n"
    x = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    for o in offs:
        out += b"%010d 00000 n \n" % o
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, x)
    return bytes(out)


def pdf_xref_stream() -> bytes:
    objs = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [] /Count 0 >>"]
    out = bytearray(b"%PDF-1.5\n%\xe2\xe3\xcf\xd3\n")
    offs = []
    for i, o in enumerate(objs, 1):
        offs.append(len(out))
        out += b"%d 0 obj\n" % i + o + b"\nendobj\n"
    x = len(out)
    rows = b"\x00\x00\x00\xff" + b"".join(b"\x01" + struct.pack(">H", o) + b"\x00" for o in offs) \
        + b"\x01" + struct.pack(">H", x) + b"\x00"
    data = zlib.compress(rows)
    out += (b"3 0 obj\n<< /Type /XRef /Size 4 /W [1 2 1] /Root 1 0 R /Filter /FlateDecode /Length %d >>\nstream\n"
            % len(data)) + data + b"\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n" % x
    return bytes(out)


def docx(stored=True, content_types=True) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_STORED if stored else zipfile.ZIP_DEFLATED) as z:
        if content_types:
            z.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types/>')
        z.writestr("word/document.xml", "<w:document>" + "merhaba dünya " * 200 + "</w:document>")
    return b.getvalue()


def ole2(stream_size=4096) -> bytes:
    """Minimal v3 compound file: sector 0 FAT, 1 directory, 2.. one 'WordDocument' stream."""
    ss = 512
    n = (stream_size + ss - 1) // ss
    E, F = V.ENDOFCHAIN, V.FREESECT
    fat = [V.FATSECT, E] + [3 + i for i in range(n - 1)] + [E]
    fat += [F] * (128 - len(fat))
    hdr = V.OLE_SIG + bytes(16) + struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6) + bytes(6)
    hdr += struct.pack("<9I", 0, 1, 1, 0, 4096, E, 0, E, 0) + struct.pack("<109I", 0, *([F] * 108))

    def entry(name, typ, child, start, size):
        nm = (name + "\0").encode("utf-16-le")
        return (nm.ljust(64, b"\0") + struct.pack("<HBB", len(nm), typ, 1)
                + struct.pack("<III", V.NOSTREAM, V.NOSTREAM, child) + bytes(16 + 4 + 16)
                + struct.pack("<IQ", start, size))
    d = entry("Root Entry", 5, 1, E, 0) + entry("WordDocument", 2, V.NOSTREAM, 2, stream_size)
    d = d.ljust(ss, b"\0")
    body = struct.pack("<128I", *fat) + d + bytes(RNG.randrange(256) for _ in range(n * ss))
    return hdr + body


def vint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def rar5() -> bytes:
    def hdr(body):
        sz = vint(len(body))
        return struct.pack("<I", zlib.crc32(sz + body)) + sz + body
    data = b"hello world"
    name = "belge.txt".encode()
    fh = (vint(2) + vint(2) + vint(len(data)) + vint(0) + vint(len(data)) + vint(0x20) + vint(0) + vint(0)
          + vint(len(name)) + name)
    return b"Rar!\x1a\x07\x01\x00" + hdr(vint(1) + vint(0) + vint(0)) + hdr(fh) + data + hdr(vint(5) + vint(0) + vint(0))


def rar4() -> bytes:
    body = struct.pack("<BHH", 0x73, 0, 13) + bytes(6)
    main = struct.pack("<H", zlib.crc32(body) & 0xFFFF) + body
    return b"Rar!\x1a\x07\x00" + main + bytes.fromhex("c43d7b00400700")


def sevenz() -> bytes:
    packed = b"\x00\x01\x02\x03\x04"
    nh = b"\x01\x04\x06\x00\x01\x09\x05\x00\x00\x00"
    tail = struct.pack("<QQI", len(packed), len(nh), zlib.crc32(nh))
    return V.SEVENZ + b"\x00\x04" + struct.pack("<I", zlib.crc32(tail)) + tail + packed + nh


def mp3(frames=30) -> bytes:
    tag = b"ID3\x03\x00\x00" + bytes([0, 0, 0, 20]) + bytes(20)
    fr = b"\xff\xfb\x90\x00" + bytes(range(1, 256)) + bytes(range(1, 159))      # 417 bytes, no FF inside
    assert len(fr) == 417
    return tag + fr * frames + b"TAG" + bytes(125)


def box(t: bytes, payload: bytes) -> bytes:
    return struct.pack(">I", 8 + len(payload)) + t + payload


def mp4(stco_off=None, with_moov=True) -> bytes:
    ftyp = box(b"ftyp", b"isom\x00\x00\x02\x00isommp41")
    payload = bytes(range(256)) * 4

    def moov(off):
        stco = box(b"stco", b"\x00\x00\x00\x00" + struct.pack(">II", 1, off))
        return box(b"moov", box(b"mvhd", bytes(100)) + box(b"trak", box(b"mdia", box(b"minf", box(b"stbl", stco)))))
    if not with_moov:
        return ftyp + box(b"mdat", payload)
    m = moov(0)
    off = len(ftyp) + len(m) + 8
    return ftyp + moov(off if stco_off is None else stco_off) + box(b"mdat", payload)


def wav(extra_chunk=b"") -> bytes:
    fmt = struct.pack("<HHIIHH", 1, 1, 8000, 16000, 2, 16)
    data = bytes(range(256)) * 2
    body = b"WAVE" + b"fmt " + struct.pack("<I", 16) + fmt + extra_chunk + b"data" + struct.pack("<I", len(data)) + data
    return b"RIFF" + struct.pack("<I", len(body)) + body


def avi() -> bytes:
    hdrl = b"LIST" + struct.pack("<I", 4 + 8 + 56) + b"hdrl" + b"avih" + struct.pack("<I", 56) + bytes(56)
    movi = b"LIST" + struct.pack("<I", 4 + 8 + 4) + b"movi" + b"00dc" + struct.pack("<I", 4) + b"\x01\x02\x03\x04"
    body = b"AVI " + hdrl + movi
    return b"RIFF" + struct.pack("<I", len(body)) + body


def mkv() -> bytes:
    doctype = b"\x42\x82\x84webm"
    ebml = b"\x1a\x45\xdf\xa3" + bytes([0x80 | len(doctype)]) + doctype
    info = b"\x15\x49\xa9\x66\x87\x2a\xd7\xb1\x83\x0f\x42\x40"
    cluster = b"\x1f\x43\xb6\x75\x84\xe7\x81\x00\x00"[:4] + b"\x83\xe7\x81\x00"
    seg_body = info + cluster
    return ebml + b"\x18\x53\x80\x67" + bytes([0x80 | len(seg_body)]) + seg_body


def flac() -> bytes:
    return b"fLaC" + bytes([0x80, 0, 0, 34]) + bytes(34) + b"\xff\xf8\x69\x08\x00\x00" + bytes(100)


def ogg() -> bytes:
    def page(flags, seq, data):
        return (b"OggS\x00" + bytes([flags]) + bytes(8) + b"\x01\x00\x00\x00" + struct.pack("<I", seq) + bytes(4)
                + bytes([1, len(data)]) + data)
    return page(2, 0, b"\x01vorbis" + bytes(23)) + page(0, 1, bytes(50)) + page(4, 2, bytes(10))


def pe() -> bytes:
    dos = bytearray(64)
    dos[:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    coff = b"PE\x00\x00" + struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, 0xE0, 0x102)
    opt = bytearray(0xE0)
    struct.pack_into("<H", opt, 0, 0x10B)
    struct.pack_into("<I", opt, 36, 0x200)
    struct.pack_into("<I", opt, 92, 16)
    sec = b".text\x00\x00\x00" + struct.pack("<IIII", 0x100, 0x1000, 0x200, 0x200) + bytes(16)
    head = bytes(dos) + coff + bytes(opt) + sec
    return head.ljust(0x200, b"\x00") + b"\x90" * 0x200


def text_tr() -> bytes:
    return ("Müşteri listesi: Şükrü, Ayşe, Iğdır, İzmir, çalışma, öğrenci.\r\n" * 200).encode("utf-8")


def rand(n: int) -> bytes:
    return bytes(RNG.randrange(256) for _ in range(n))


# --------------------------------------------------------------------------- harness

class Base(unittest.TestCase):
    def setUp(self):
        # these tests assert the Turkish detail texts (FORMATBACK_LANG=tr); English is the default
        env = mock.patch.dict(os.environ, {"FORMATBACK_LANG": "tr"})
        env.start()
        self.addCleanup(env.stop)
        self.dir = tempfile.mkdtemp(prefix="ntfsrecon_val_")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def check(self, data: bytes, ext: str, status: str = "OK", name: str | None = None):
        p = os.path.join(self.dir, name or f"f.{ext}")
        with open(p, "wb") as f:
            f.write(data)
        size, res, detail, checker = V.check_file(p, ext, status, str(len(data)), tools={})
        return res, detail, checker

    def assertResult(self, data, ext, want, **kw):
        res, detail, checker = self.check(data, ext, **kw)
        self.assertEqual(res, want, f".{ext}: {res} ({checker}) {detail}")
        return detail

    def assertNotCorrupt(self, data, ext):
        res, detail, checker = self.check(data, ext)
        self.assertNotIn(res, (V.CORRUPT, V.TRUNC), f".{ext}: {res} ({checker}) {detail}")
        return res, detail


def corrupt_at(data: bytes, off: int, junk: bytes) -> bytes:
    return data[:off] + junk + data[off + len(junk):]


class Images(Base):
    def test_jpeg(self):
        j = jpeg()
        self.assertResult(j, "jpg", V.OK)
        self.assertResult(j[:-2], "jpg", V.TRUNC)                         # EOI missing
        self.assertResult(j[:-3] + b"\xff\x05\x3f\xff\xd9", "jpg", V.CORRUPT)  # bogus marker in scan data
        i = j.index(b"\xff\xc0")                                         # SOF replaced by garbage after DQT
        self.assertResult(j[:i] + b"\x12\x34" + j[i + 2:], "jpg", V.CORRUPT)
        self.assertResult(j + b"camera trailer", "jpg", V.OK)
        self.assertResult(rand(3000), "jpg", V.CORRUPT)                  # no magic at all (first cluster foreign)
        self.assertResult(bytes(8192), "jpg", V.CORRUPT)                 # zero-filled
        self.assertResult(png(), "jpg", V.OK)                            # PNG named .jpg: checked as PNG
        # progressive exports (seen on iPhone DCIM copies): an empty DHT (length 2) before the next SOS is legal
        k = j.index(b"\xff\xd9")
        self.assertResult(j[:k] + b"\xff\xc4\x00\x02" + j[j.index(b"\xff\xda"):], "jpg", V.OK)
        self.assertResult(j[:k] + b"\xff\xc4\x00\x03\x00" + j[j.index(b"\xff\xda"):], "jpg", V.CORRUPT)

    def test_jpeg_synthetic_header_only_is_not_corrupt(self):
        # What the synthetic fixtures contain: SOI + APP0 + random body + EOI.  No anchor -> unsupported.
        hdr = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x01\x00H\x00H\x00\x00"
        for _ in range(200):
            res, detail, _ = self.check(hdr + rand(RNG.randrange(100, 4000)) + b"\xff\xd9", "jpg")
            self.assertEqual(res, V.UNSUP, detail)
            self.assertTrue(detail.startswith(V.UNREC), detail)

    def test_png(self):
        p = png()
        self.assertResult(p, "png", V.OK)
        self.assertResult(p[:-12], "png", V.TRUNC)                       # IEND gone
        i = p.index(b"IDAT") + 6
        self.assertResult(corrupt_at(p, i, b"\x00\x00"), "png", V.CORRUPT)
        for _ in range(50):                                              # synthetic style
            res, d = self.assertNotCorrupt(V.PNG_SIG + b"\x00\x00\x00\rIHDR" + rand(2000)
                                           + b"\x00\x00\x00\x00IEND\xaeB`\x82", "png")
            self.assertEqual(res, V.UNSUP)

    def test_gif(self):
        self.assertResult(GIF, "gif", V.OK)
        self.assertResult(GIF[:-1], "gif", V.TRUNC)
        self.assertResult(GIF[:-1] + b"\x99garbage-garbage", "gif", V.CORRUPT)

    def test_bmp(self):
        b = bmp()
        self.assertResult(b, "bmp", V.OK)
        self.assertResult(b[:60], "bmp", V.TRUNC)

    def test_tiff(self):
        t = tiff()
        self.assertResult(t, "tif", V.OK)
        self.assertResult(t[:-2], "tif", V.TRUNC)


class Documents(Base):
    def test_pdf(self):
        p = pdf()
        self.assertResult(p, "pdf", V.OK)
        self.assertResult(p[:-20], "pdf", V.TRUNC)                       # %%EOF gone
        i = p.index(b"2 0 obj")                                          # object 2 overwritten
        self.assertResult(corrupt_at(p, i, b"\x8f" * 40), "pdf", V.CORRUPT)
        self.assertResult(b"junk" * 10 + p, "pdf", V.OK)                 # offsets relative to %PDF-
        bad_sx = p.replace(b"startxref\n%d" % p.index(b"xref\n0 4"), b"startxref\n12")
        self.assertResult(bad_sx, "pdf", V.OK)                           # readers repair a wrong startxref
        self.assertResult(bytes(4096) + p[4096:], "pdf", V.CORRUPT)      # header zeroed

    def test_pdf_xref_stream(self):
        p = pdf_xref_stream()
        d = self.assertResult(p, "pdf", V.OK)
        self.assertIn("xref akışı", d)
        i = p.index(b"2 0 obj")
        self.assertResult(corrupt_at(p, i, b"\x8f" * 30), "pdf", V.CORRUPT)

    def test_pdf_synthetic_not_corrupt(self):
        for _ in range(30):
            res, d = self.assertNotCorrupt(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n" + rand(5000)
                                           + b"\nstartxref\n0\n%%EOF\n", "pdf")
            self.assertEqual(res, V.UNSUP)

    def test_zip_ooxml(self):
        d = docx()
        self.assertResult(d, "docx", V.OK)
        self.assertResult(docx(stored=False), "docx", V.OK)
        i = d.index(b"merhaba")
        self.assertResult(corrupt_at(d, i, b"XXXXXXX"), "docx", V.CORRUPT)      # member CRC
        dd = docx(stored=False)
        i = dd.index(b"word/document.xml") + len("word/document.xml") + 10
        self.assertResult(corrupt_at(dd, i, b"\xff\x00\xff\x00"), "docx", V.CORRUPT)  # deflate stream
        self.assertResult(d[:len(d) // 2], "docx", V.TRUNC)                     # central directory gone
        self.assertResult(docx(content_types=False), "docx", V.CORRUPT)
        self.assertResult(b"PK\x05\x06" + bytes(18), "zip", V.OK)               # empty archive

    def test_zip_synthetic_not_corrupt(self):
        for ext in ("docx", "xlsx", "zip"):
            for _ in range(30):
                res, d = self.assertNotCorrupt(b"PK\x03\x04\x14\x00\x06\x00" + rand(3000) + b"PK\x05\x06" + bytes(18),
                                               ext)
                self.assertEqual(res, V.UNSUP, d)

    def test_ole2(self):
        o = ole2()
        self.assertResult(o, "doc", V.OK)
        loop = bytearray(o)
        struct.pack_into("<I", loop, 512 + 5 * 4, 3)                     # FAT[5] -> 3: chain loop
        self.assertResult(bytes(loop), "doc", V.CORRUPT)
        self.assertResult(o[:512 * 6], "doc", V.TRUNC)
        self.assertResult(b"<html><body>Excel export</body></html>", "xls", V.OK)  # .xls holding HTML
        bad = bytearray(o)
        bad[28:30] = b"\x00\x00"                                         # byte-order mark gone
        self.assertResult(bytes(bad), "doc", V.CORRUPT)

    def test_text(self):
        t = text_tr()
        self.assertIn("utf-8", self.assertResult(t, "txt", V.OK))
        d = self.assertResult((t + "ş".encode())[:-1], "txt", V.OK)    # cut inside the last character
        self.assertIn("utf-8", d)
        self.assertIn("yarım", d)
        self.assertResult("Şükrü Bey'e mektup\r\n".encode("cp1254") * 50, "txt", V.OK)
        self.assertResult(b"\xff\xfe" + "Kayıt Defteri\r\n".encode("utf-16-le") * 100, "reg", V.OK)
        self.assertResult(t[:8192] + bytes(8192) + t[8192:], "txt", V.CORRUPT)      # zero cluster inside
        self.assertResult(t[:8192] + rand(4096) + t[8192:], "csv", V.CORRUPT)       # foreign cluster inside
        self.assertResult(bytes(10000), "txt", V.CORRUPT)
        self.assertResult(rand(10000), "txt", V.UNSUP)                              # not text at all


class Archives(Base):
    def test_rar5(self):
        r = rar5()
        self.assertResult(r, "rar", V.OK)
        i = r.index(b"belge")
        self.assertResult(corrupt_at(r, i, b"X"), "rar", V.CORRUPT)
        self.assertResult(r[:r.index(b"hello") + 4], "rar", V.TRUNC)

    def test_rar4(self):
        r = rar4()
        self.assertResult(r, "rar", V.OK)
        self.assertResult(corrupt_at(r, 10, b"\x01"), "rar", V.CORRUPT)

    def test_7z(self):
        z = sevenz()
        self.assertResult(z, "7z", V.OK)
        self.assertResult(corrupt_at(z, len(z) - 3, b"\xee"), "7z", V.CORRUPT)
        self.assertResult(z[:-4], "7z", V.TRUNC)
        self.assertResult(z[:6] + b"\x00\x04" + bytes(24) + rand(100), "7z", V.TRUNC)   # never finished


class Media(Base):
    def test_mp3(self):
        m = mp3()
        self.assertIn("30 MPEG", self.assertResult(m, "mp3", V.OK))
        start = 30
        self.assertResult(corrupt_at(m, start + 5 * 417, rand(11 * 417)), "mp3", V.CORRUPT)
        self.assertResult(corrupt_at(m, start + 5 * 417, bytes(11 * 417)), "mp3", V.CORRUPT)
        self.assertResult(m[:-128 - 200], "mp3", V.OK)                  # last frame cut: plays fine
        for _ in range(20):                                              # synthetic: ID3 + random
            res, d = self.assertNotCorrupt(b"ID3\x03\x00\x00\x00\x00\x0f\x76" + rand(20000), "mp3")

    def test_changed_rules_are_checked_again(self):
        d = tempfile.mkdtemp(prefix="vrev_")
        try:
            vpath = os.path.join(d, "validation.csv")
            with open(vpath, "w", encoding="utf-8", newline="") as f:
                w = csv.DictWriter(f, V.VFIELDS)
                w.writeheader()
                for i, ck in enumerate(("jpeg", "png", "mp3+ffprobe", "")):
                    w.writerow(dict(source="VOL1", path=f"a{i}", ext="x", size=1, manifest_status="OK",
                                    check="ok", detail="", checker=ck))
            self.assertEqual(V._drop_outdated(vpath, lambda *a: None), 2)       # jpeg and mp3 rows redone
            with open(vpath, encoding="utf-8", newline="") as f:
                self.assertEqual([r["checker"] for r in csv.DictReader(f)], ["png", ""])
            self.assertEqual(V._drop_outdated(vpath, lambda *a: None), 0)       # only once
        finally:
            shutil.rmtree(d)

    def test_mp3_mixed_in(self):
        m = mp3()
        start, fr = 30, 417
        body = m[start:-128]
        # cut mid-frame at a "cluster boundary", another song (same settings) continues: never OK
        spliced = m[:start] + body[:5 * fr + 100] + body[:20 * fr] + m[-128:]
        self.assertResult(spliced, "mp3", V.CORRUPT)
        # another song with a different sample rate (48 kHz, 128 kbps -> 384-byte frames) follows
        other = (b"\xff\xfb\x94\x00" + bytes(range(1, 256)) + bytes(range(1, 126))) * 12
        self.assertResult(m[:start] + body[:10 * fr] + other + m[-128:], "mp3", V.CORRUPT)

    def test_mp3_vbr_count(self):
        def xing(n):
            fr = bytearray(b"\xff\xfb\x90\x00" + bytes(413))
            fr[36:48] = b"Info" + struct.pack(">II", 1, n)
            return bytes(fr)
        m = mp3(30)
        tag, body, tail = m[:30], m[30:-128], m[-128:]
        self.assertResult(tag + xing(30) + body + tail, "mp3", V.OK)
        self.assertResult(tag + xing(30) + body[:20 * 417] + tail, "mp3", V.TRUNC)
        self.assertResult(tag + xing(30) + body + body[:10 * 417] + tail, "mp3", V.CORRUPT)

    def test_mp4(self):
        v = mp4()
        self.assertResult(v, "mp4", V.OK)
        self.assertResult(v[:-100], "mp4", V.TRUNC)                     # mdat cut
        self.assertResult(v + b"\x00\x00\x00\x10\x01\x02\x03\x04" + bytes(8), "mp4", V.CORRUPT)
        self.assertResult(mp4(with_moov=False), "mp4", V.TRUNC)         # moov missing
        self.assertResult(mp4(stco_off=10 ** 7), "mp4", V.TRUNC)        # samples beyond EOF
        self.assertResult(v, "mov", V.OK)
        for _ in range(30):
            res, d = self.assertNotCorrupt(b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom" + rand(3000), "mp4")
            self.assertEqual(res, V.UNSUP)

    def test_riff(self):
        self.assertResult(wav(), "wav", V.OK)
        self.assertResult(wav()[:-50], "wav", V.TRUNC)
        self.assertResult(wav(b"\x01\x02\x03\x04" + struct.pack("<I", 4) + b"abcd"), "wav", V.CORRUPT)
        self.assertResult(avi(), "avi", V.OK)
        self.assertResult(avi()[:-6], "avi", V.TRUNC)

    def test_mkv(self):
        k = mkv()
        self.assertResult(k, "webm", V.OK)
        self.assertResult(k[:-3], "webm", V.TRUNC)

    def test_flac_ogg(self):
        self.assertResult(flac(), "flac", V.OK)
        self.assertResult(flac()[:20], "flac", V.TRUNC)
        self.assertResult(ogg(), "ogg", V.OK)
        self.assertResult(ogg()[:-5], "ogg", V.TRUNC)


class Executables(Base):
    def test_pe(self):
        p = pe()
        self.assertResult(p, "exe", V.OK)
        self.assertResult(p[:0x1F0], "dll", V.TRUNC)
        self.assertResult(b"\x00" * 0x400, "dll", V.CORRUPT)
        res, d = self.assertNotCorrupt(b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00" + rand(3000), "dll")
        self.assertEqual(res, V.UNSUP)
        self.assertResult(rand(4096), "sys", V.UNSUP)                   # pagefile.sys is not a PE file


class CheckFile(Base):
    def test_missing_empty_unknown_encrypted(self):
        self.assertEqual(V.check_file(os.path.join(self.dir, "yok.jpg"), "jpg")[1], V.MISSING)
        self.assertResult(b"", "jpg", V.EMPTY)
        res, d, c = self.check(rand(5000), "xyz")
        self.assertEqual((res, c), (V.UNSUP, "none"))
        res, d, c = self.check(rand(5000), "jpg", status="ENCRYPTED")
        self.assertEqual(res, V.UNSUP)
        self.assertIn("EFS", d)

    def test_mismatch_note_and_size_note(self):
        d = self.assertResult(png(), "jpg", V.OK)
        self.assertIn("uzantı .jpg", d)
        p = os.path.join(self.dir, "a.png")
        with open(p, "wb") as f:
            f.write(png())
        self.assertIn("manifest boyutu", V.check_file(p, "png", "OK", "99999", {})[2])

    def test_timeout_is_unsupported(self):
        old = V.BASE_SECONDS
        try:
            V.BASE_SECONDS = -1.0
            res, d, _ = self.check(text_tr() * 50, "txt")
            self.assertEqual(res, V.UNSUP)
            self.assertIn("zaman aşımı", d)
        finally:
            V.BASE_SECONDS = old

    def test_checker_bug_is_unsupported(self):
        orig = V.CHECKERS["png"]
        try:
            V.CHECKERS["png"] = lambda s: 1 / 0
            res, d, _ = self.check(png(), "png")
            self.assertEqual(res, V.UNSUP)
            self.assertIn("ZeroDivisionError", d)
        finally:
            V.CHECKERS["png"] = orig


class Orchestration(Base):
    def make_out(self):
        out = os.path.join(self.dir, "out")
        vol = os.path.join(out, "VOL1_old")
        os.makedirs(os.path.join(vol, "Belgeler"))
        os.makedirs(os.path.join(out, "CARVED", "jpg"))
        files = {"Belgeler/rapor.pdf": (pdf(), "OK"), "Belgeler/foto.jpg": (jpeg(), "OK"),
                 "Belgeler/bozuk.png": (png()[:-12], "PARTIAL"), "Belgeler/not.txt": (text_tr(), "SUSPECT")}
        fields = ["status", "path", "volume", "recno", "seq", "is_dir", "in_use", "size", "sha256", "notes"]
        with open(os.path.join(out, "VOL1_old.manifest.csv"), "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fields, extrasaction="ignore")
            w.writeheader()
            w.writerow(dict(status="DIR", path="Belgeler", is_dir=1, size=0))
            w.writerow(dict(status="OVERWRITTEN", path="Belgeler/yok.doc", is_dir=0, size=10))
            w.writerow(dict(status="NO_DATA_ATTR", path="Belgeler/bos", is_dir=0, size=0))
            for p, (data, st) in files.items():
                with open(os.path.join(vol, p), "wb") as g:
                    g.write(data)
                w.writerow(dict(status=st, path=p, is_dir=0, size=len(data)))
        with open(os.path.join(out, "CARVED", "jpg", "f0001.jpg"), "wb") as g:
            g.write(jpeg())
        with open(os.path.join(out, "CARVED.manifest.csv"), "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["status", "path", "ext", "size", "offset", "sha256", "photorec_name", "note"])
            w.writerow(["KEPT", "CARVED/jpg/f0001.jpg", "jpg", len(jpeg()), 123, "", "f0001.jpg", ""])
            w.writerow(["DUP_NAMED", "", "jpg", 10, 456, "", "f0002.jpg", ""])
        return out

    def read(self, out):
        with open(os.path.join(out, "validation.csv"), encoding="utf-8") as f:
            return list(csv.DictReader(f))

    def test_validate_and_resume(self):
        out = self.make_out()
        s = V.validate(out, verbose=False, workers=1, external=False)
        rows = self.read(out)
        by = {r["path"]: r for r in rows}
        self.assertEqual(len(rows), 6)
        self.assertEqual(by["VOL1_old/Belgeler/rapor.pdf"]["check"], V.OK)
        self.assertEqual(by["VOL1_old/Belgeler/bozuk.png"]["check"], V.TRUNC)
        self.assertEqual(by["VOL1_old/Belgeler/yok.doc"]["check"], V.MISSING)
        self.assertEqual(by["CARVED/jpg/f0001.jpg"]["source"], "carved")
        self.assertEqual(by["CARVED/jpg/f0001.jpg"]["check"], V.OK)
        self.assertEqual(s["files"], 6)
        self.assertEqual(s["by_check"]["ok"], 4)
        with open(os.path.join(out, "validation.summary.json")) as f:
            self.assertEqual(json.load(f)["files"], 6)
        # resume: nothing new; then a half-written last line is repaired and re-checked
        s2 = V.validate(out, verbose=False, workers=1, external=False)
        self.assertEqual(s2["this_run"]["files"], 0)
        self.assertEqual(s2["files"], 6)
        with open(os.path.join(out, "validation.csv"), "rb+") as f:
            data = f.read()
            f.seek(0)
            f.truncate()
            f.write(data[:-10])
        s3 = V.validate(out, verbose=False, workers=1, external=False)
        self.assertEqual(s3["this_run"]["files"], 1)
        self.assertEqual(len(self.read(out)), 6)

    def test_dead_worker_only_marks_its_file(self):
        out = self.make_out()
        os.environ["NTFSRECON_TEST_CRASH_ON"] = "foto.jpg"
        try:
            V.validate(out, verbose=False, workers=2, external=False)
        finally:
            del os.environ["NTFSRECON_TEST_CRASH_ON"]
        by = {r["path"]: r for r in self.read(out)}
        self.assertEqual(len(by), 6)
        self.assertIn("çöktü", by["VOL1_old/Belgeler/foto.jpg"]["detail"])
        self.assertEqual(by["VOL1_old/Belgeler/rapor.pdf"]["check"], V.OK)   # same batch, retried alone
        self.assertEqual(by["CARVED/jpg/f0001.jpg"]["check"], V.OK)

    def test_pool_matches_inline(self):
        out = self.make_out()
        V.validate(out, verbose=False, workers=1, external=False)
        a = {r["path"]: r["check"] for r in self.read(out)}
        os.remove(os.path.join(out, "validation.csv"))
        V.validate(out, verbose=False, workers=2, external=False)
        b = {r["path"]: r["check"] for r in self.read(out)}
        self.assertEqual(a, b)


if __name__ == "__main__":
    unittest.main()
