"""Unit tests for ntfsrecon parsing primitives (hand-built vectors)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from ntfsrecon import lznt1, ntfs  # noqa: E402
from ntfsrecon.analyze import Ranges, bitmap_to_ranges  # noqa: E402
from ntfsrecon.extract import Namer, pieces, safe_name  # noqa: E402,F401


class RunlistTests(unittest.TestCase):
    def test_example_with_sparse_and_negative(self):
        # 0x21: len 1 byte, off 2 bytes: 0x18 clusters at LCN 0x5634
        # 0x01: sparse 0x10 clusters
        # 0x11: 0x08 clusters at delta -0x10 (0xF0)
        data = bytes([0x21, 0x18, 0x34, 0x56, 0x01, 0x10, 0x11, 0x08, 0xF0, 0x00])
        runs = ntfs.decode_runlist(data, 0)
        self.assertEqual(runs, [ntfs.Run(0, 0x5634, 0x18), ntfs.Run(0x18, None, 0x10), ntfs.Run(0x28, 0x5624, 8)])
        self.assertEqual(ntfs.runs_lookup(runs, 0x29), 0x5625)
        self.assertIsNone(ntfs.runs_lookup(runs, 0x19))

    def test_pieces_reports_missing(self):
        runs = [ntfs.Run(0, 100, 4), ntfs.Run(6, None, 2)]
        self.assertEqual(list(pieces(runs, 0, 10)), [(100, 4), ("missing", 2), (None, 2), ("missing", 2)])
        self.assertEqual(list(pieces(runs, 2, 3)), [(102, 2), ("missing", 1)])


class Lznt1Tests(unittest.TestCase):
    def test_backref(self):
        body = bytes([0x08]) + b"abc" + bytes([0x06, 0x20])   # 3 literals + copy(len 9, disp 3)
        chunk = (0xB000 | (len(body) - 1)).to_bytes(2, "little") + body
        self.assertEqual(lznt1.decompress(chunk, 12), b"abc" * 4)

    def test_uncompressed_chunk(self):
        payload = bytes(range(256)) * 16
        chunk = (0x3000 | 0xFFF).to_bytes(2, "little") + payload
        self.assertEqual(lznt1.decompress(chunk, 4096), payload)


class FixupTests(unittest.TestCase):
    def test_fixup(self):
        b = bytearray(1024)
        b[0x30:0x36] = bytes([0x07, 0x00, 0xAA, 0xBB, 0xCC, 0xDD])
        b[510:512] = b"\x07\x00"
        b[1022:1024] = b"\x07\x00"
        fixed, ok = ntfs.apply_fixup(bytes(b), 0x30, 3)
        self.assertTrue(ok)
        self.assertEqual(fixed[510:512], b"\xAA\xBB")
        self.assertEqual(fixed[1022:1024], b"\xCC\xDD")
        b[1022] = 0x99
        self.assertFalse(ntfs.apply_fixup(bytes(b), 0x30, 3)[1])


class RangeTests(unittest.TestCase):
    def test_bitmap(self):
        bm = bytes([0b00000111, 0xFF, 0x00, 0b10000000])
        self.assertEqual(bitmap_to_ranges(bm, 1000, 10), [(1000, 1030), (1080, 1160), (1310, 1320)])

    def test_overlap(self):
        r = Ranges([(0, 10), (20, 30), (5, 12)])
        self.assertEqual(r.to_list(), [[0, 12], [20, 30]])
        self.assertEqual(r.overlap(8, 25), 9)
        self.assertTrue(r.contains(11))
        self.assertFalse(r.contains(12))


class NameTests(unittest.TestCase):
    def test_long_turkish_name_fits_255_bytes(self):
        n = "çğışöüİ" * 30 + ".docx"
        s = safe_name(n, 1234, win=False)
        self.assertLessEqual(len(s.encode()), 255)
        w = safe_name(n, 1234, win=True)            # NTFS counts UTF-16 units, not bytes
        self.assertLessEqual(len(w.encode("utf-16-le")) // 2, 255)
        self.assertTrue(s.endswith("~1234.docx"))

    def test_unique(self):
        nm = Namer(win=False)
        self.assertEqual(nm.take("a", "x.txt", 1), ("x.txt", False))
        self.assertEqual(nm.take("a", "x.txt", 2), ("x~2.txt", True))
        self.assertEqual(safe_name("a/b", 1), "a_b")
        self.assertEqual(safe_name("..", 1, win=False), "__")
        self.assertEqual(safe_name("..", 1, win=True), "__")


# --------------------------------------------------------------------------- review fixes (crafted bytes)

import json  # noqa: E402
import sqlite3  # noqa: E402
import tempfile  # noqa: E402

sys.path.insert(0, os.path.dirname(__file__))
import build_synthetic as B  # noqa: E402  (independent builder: used only to craft bytes)

from ntfsrecon import analyze as AN  # noqa: E402
from ntfsrecon import extract as EX  # noqa: E402
from ntfsrecon.scan import SCHEMA  # noqa: E402
from ntfsrecon.tree import ROOT, Node, Tree, build_tree  # noqa: E402

T0 = B.ft(2012, 3, 4, 5, 6, 7)
TIMES = (T0, T0, T0, T0)


def ref(recno, seq):
    return recno | (seq << 48)


def fn_attr(parent, name, ns=B.NS_WIN32, flags=0x20):
    return B.attr_resident(B.AT_FN, B.fn_value(parent, TIMES, 0, 0, flags, name, ns), indexed=1)


def si_attr():
    return B.attr_resident(B.AT_SI, B.si_value(T0, T0, T0, T0, 0x20))


_DBS = []


def tearDownModule():
    for db in _DBS:
        db.close()


def new_db(tmp, records, vol=0):
    """records: [(off, raw)] -> case db with records + rec_volume(vol)."""
    db = sqlite3.connect(os.path.join(tmp, "case.sqlite"))
    _DBS.append(db)
    db.executescript(SCHEMA)
    db.execute("CREATE TABLE rec_volume(off INTEGER PRIMARY KEY, vol INTEGER, recno INTEGER, src TEXT)")
    for off, raw in records:
        recno = ntfs.u32(raw, 0x2C)[0]
        db.execute("INSERT INTO records VALUES(?,?,?,?)", (off, len(raw), recno, raw))
        db.execute("INSERT INTO rec_volume VALUES(?,?,?,?)", (off, vol, recno, "indx"))
    db.commit()
    return db


VOL = dict(id=0, role="current", start=0, cluster_size=4096, size=1 << 30)


class SeqTests(unittest.TestCase):
    """C3: a placeholder for (recno, seq) must not adopt children that reference another seq."""

    def test_placeholder_does_not_accept_other_seq(self):
        t = Tree(dict(role="old"))
        r = Node(ROOT, ROOT, 5)
        t.nodes[ROOT] = r
        ph = Node((900, 3), 900, 3)
        ph.placeholder = ph.is_dir = True
        ph.parent = (ROOT, 5)
        t.nodes[(900, 3)] = ph
        f = Node(1234, 1234, 2)
        f.parent = (900, 7)
        t.nodes[1234] = f
        self.assertIsNone(t.parent_key(f))
        f.parent = (900, 3)
        self.assertEqual(t.parent_key(f), (900, 3))

    def test_parent_must_be_directory_with_matching_seq(self):
        t = Tree(dict(role="old"))
        p = Node(50, 50, 4)
        p.is_dir = False
        t.nodes[50] = p
        f = Node(60, 60, 1)
        f.parent = (50, 4)
        t.nodes[60] = f
        self.assertIsNone(t.parent_key(f))          # a file cannot be a parent
        p.is_dir = True
        self.assertEqual(t.parent_key(f), 50)
        f.parent = (50, 3)
        self.assertIsNone(t.parent_key(f))          # stale reference
        p.in_use, p.seq = False, 4                  # deleted dir: seq bumped by one on delete
        self.assertEqual(t.parent_key(f), 50)


class TornRecordTests(unittest.TestCase):
    """M1: a record whose sector trailer does not match the USN is used but flagged SUSPECT."""

    def test_torn_record_is_suspect(self):
        raw = bytearray(B.mft_record(70, 1, 0x01, [si_attr(), fn_attr(ref(5, 5), "a.txt"),
                                                   B.attr_resident(B.AT_DATA, b"hello")], usn=7))
        raw[1022] ^= 0xFF                           # torn second sector
        rec = ntfs.parse_mft_record(bytes(raw))
        self.assertFalse(rec.fixup_ok)
        with tempfile.TemporaryDirectory() as tmp:
            db = new_db(tmp, [(4096, bytes(raw))])
            t = build_tree(db, VOL, tmp)
            n = t.nodes[70]
            self.assertFalse(n.fixup_ok)
            hdr, runs, resident, notes = EX.collect_data(db, t, n)
            self.assertIn("fixup_failed", notes)
            info = dict(notes=notes, data_bytes=5, overlap=0, head=resident)
            self.assertEqual(EX.status_of(info, n, name="a.txt", size=5), "SUSPECT")
            db.close()


def _fs_makes_holes(tmp):
    p = os.path.join(tmp, "probe")
    with open(p, "wb") as f:
        f.write(b"x")
        f.seek(8 << 20)
        f.write(b"y")
    st = os.stat(p)
    return hasattr(st, "st_blocks") and st.st_blocks * 512 < (4 << 20)


def _img(tmp, size=1 << 20, fill=b"\x11"):
    p = os.path.join(tmp, "img.bin")
    with open(p, "wb") as f:
        f.write(fill * size)
    return AN.Image(p)


class BogusSizeTests(unittest.TestCase):
    """M3: absurd sizes are not written; runs beyond the image become holes."""

    def test_bogus_real_size_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            img = _img(tmp)
            vol = dict(start=0, cluster_size=4096, size=1 << 20)
            hdr = ntfs.Attribute(0x80, "", 0, 0, False, real_size=2 << 50, init_size=2 << 50, alloc_size=2 << 50)
            out = os.path.join(tmp, "o")
            info = EX.write_stream(img, vol, hdr, [ntfs.Run(0, 1, 4)], None, out, None, False)
            self.assertIn("bogus_size", info["notes"])
            self.assertEqual(os.path.getsize(out), 0)
            self.assertEqual(EX.status_of(info), "INCOMPLETE")
            img.close()

    def test_bad_compression_unit(self):
        with tempfile.TemporaryDirectory() as tmp:
            img = _img(tmp)
            vol = dict(start=0, cluster_size=4096, size=1 << 20)
            hdr = ntfs.Attribute(0x80, "", ntfs.AF_COMPRESSED, 0, False, compression_unit=30,
                                 real_size=8192, init_size=8192, alloc_size=1 << 30)
            info = EX.write_stream(img, vol, hdr, [ntfs.Run(0, 1, 2)], None, os.path.join(tmp, "o"), None, False)
            self.assertIn("bad_compression_unit", info["notes"])
            img.close()

    def test_out_of_range_run_is_a_hole(self):
        with tempfile.TemporaryDirectory() as tmp:
            img = _img(tmp)
            vol = dict(start=0, cluster_size=4096, size=64 << 20)   # claims more than the image holds
            size = 16 << 20
            hdr = ntfs.Attribute(0x80, "", 0, 0, False, real_size=size, init_size=size, alloc_size=size)
            runs = [ntfs.Run(0, 1, 2), ntfs.Run(2, 1000, size // 4096 - 2)]   # 2nd run lies past the image
            out = os.path.join(tmp, "o")
            info = EX.write_stream(img, vol, hdr, runs, None, out, None, False)
            self.assertIn("runs_out_of_range", info["notes"])
            self.assertEqual(EX.status_of(info), "INCOMPLETE")
            st = os.stat(out)
            self.assertEqual(st.st_size, size)
            if _fs_makes_holes(tmp):                                 # ext4 yes; APFS does not
                self.assertLess(st.st_blocks * 512, size // 2)    # not 16 MiB of written zeros
            with open(out, "rb") as f:
                self.assertEqual(f.read(8192), b"\x11" * 8192)
            img.close()

    def test_new_deleted_overlap_is_suspect(self):
        with tempfile.TemporaryDirectory() as tmp:
            img = _img(tmp)
            vol = dict(start=0, cluster_size=4096, size=1 << 20)
            hdr = ntfs.Attribute(0x80, "", 0, 0, False, real_size=8192, init_size=8192, alloc_size=8192)
            alloc = AN.Ranges([(0, 4096)])
            ever = AN.Ranges([(0, 4096), (8192, 12288)])
            suspect = ever.subtract(alloc)
            self.assertEqual(suspect.to_list(), [[8192, 12288]])
            info = EX.write_stream(img, vol, hdr, [ntfs.Run(0, 2, 2)], None, os.path.join(tmp, "o"), alloc, False,
                                   suspect)
            self.assertIn("new_deleted", info["notes"])
            self.assertEqual(EX.status_of(info, name="x.bin", size=8192), "SUSPECT")
            img.close()


def _ext_setup(stale_too=True):
    """Base 40 (seq 3) with $ATTRIBUTE_LIST: SI, DOS-only FN and $DATA VCN 0-3 in the base, a Win32 FN and
    $DATA VCN 4-7 in extension 41 (seq 2). A stale extension 42 also points at base 40 (old leftover)."""
    base_ref = ref(40, 3)
    d0 = B.attr_nonresident(B.AT_DATA, [(100, 4)], 0, 8 * 4096, 8 * 4096, 8 * 4096)
    d1 = B.attr_nonresident(B.AT_DATA, [(200, 4)], 4, 0, 0, 0)
    dstale = B.attr_nonresident(B.AT_DATA, [(900, 4)], 4, 0, 0, 0)
    al = (B.al_entry(B.AT_SI, 0, base_ref, 0) + B.al_entry(B.AT_FN, 0, base_ref, 2)
          + B.al_entry(B.AT_FN, 0, ref(41, 2), 1) + B.al_entry(B.AT_DATA, 0, base_ref, 3)
          + B.al_entry(B.AT_DATA, 4, ref(41, 2), 0))
    base = B.mft_record(40, 3, 0x01, [si_attr(), B.attr_resident(B.AT_AL, al),
                                      fn_attr(ref(5, 5), "UZUNDO~1.TXT", B.NS_DOS), d0], ids=[0, 1, 2, 3])
    ext = B.mft_record(41, 2, 0x01, [d1, fn_attr(ref(5, 5), "uzun dosya adı.txt", B.NS_WIN32)],
                       base_ref=base_ref, ids=[0, 1])
    recs = [(40960, base), (41984, ext)]
    if stale_too:
        stale = B.mft_record(42, 7, 0x00, [dstale], base_ref=base_ref, ids=[0])
        recs.append((43008, stale))
    return recs


class AttrListTests(unittest.TestCase):
    """M6 + name merging: only the extension records named by $ATTRIBUTE_LIST are used."""

    def test_exact_selection(self):
        recs = [ntfs.parse_mft_record(r, o) for o, r in _ext_setup()]
        base, cands = recs[0], recs[1:]
        entries = ntfs.attribute_list(base)
        chosen, allowed, notes = ntfs.select_extensions(base, entries, cands)
        self.assertEqual([r.recno for r in chosen], [41])
        self.assertEqual(notes, [])
        # no attribute list -> every extension record is a stale leftover
        self.assertEqual(ntfs.select_extensions(base, None, cands)[0], [])

    def test_tree_and_data_use_listed_extension_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = new_db(tmp, _ext_setup())
            t = build_tree(db, VOL, tmp)
            n = t.nodes[40]
            self.assertEqual(n.name, "uzun dosya adı.txt")          # long name from the extension record
            hdr, runs, resident, notes = EX.collect_data(db, t, n)
            self.assertEqual([(r.vcn, r.lcn, r.length) for r in runs], [(0, 100, 4), (4, 200, 4)])
            self.assertEqual(notes, [])
            db.close()

    def test_missing_listed_extension_is_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = new_db(tmp, [r for r in _ext_setup() if r[0] != 41984])
            t = build_tree(db, VOL, tmp)
            hdr, runs, resident, notes = EX.collect_data(db, t, t.nodes[40])
            self.assertIn("extension_missing:41", notes)
            self.assertEqual([(r.vcn, r.lcn) for r in runs], [(0, 100)])    # the stale extent is not used
            db.close()


class PartitionTests(unittest.TestCase):
    """M7: an MBR written with 4 KiB logical sectors."""

    def test_4k_sector_mbr(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "d.img")
            with open(p, "wb") as f:
                f.truncate(4 << 20)
                f.seek(0)
                f.write(B.mbr_sector([(True, 0x07, 256, 512)], 0x1234))      # LBA 256 * 4096 = 1 MiB
                f.seek(1 << 20)
                f.write(B.boot_sector(1 << 20, 4095, 4096, 4, 2, 0xABCDEF))
            img = AN.Image(p)
            parts, sector = AN.detect_partitions(img)
            img.close()
            self.assertEqual(sector, 4096)
            self.assertEqual([(x.start, x.size) for x in parts], [(1 << 20, 2 << 20)])


class GenerationTests(unittest.TestCase):
    """M2: only position-consistent records inside the initialized new $MFT are new."""

    def test_classify(self):
        runs = [ntfs.Run(0, 100, 4)]            # 4 clusters of 4 KiB = 16 records at LCN 100
        S, C, RS = 0, 4096, 1024
        base = 100 * 4096
        rows = [(base, 0), (base + 5 * RS, 5),      # new
                (base + 12 * RS, 12),                # beyond the initialized size (10 records): old
                (base + 6 * RS, 900),                # record number does not match the slot: old
                (base + 20 * RS, 20)]                # outside the extents: not considered
        new, stale = AN.classify_new_generation(rows, runs, 10 * RS, S, C, RS)
        self.assertEqual(new, [base, base + 5 * RS])
        self.assertEqual(stale, 2)

    def test_fragment_ranking(self):
        frags = {1: [(0, 1)] * 5, 2: [(0, 1)] * 500}
        geom = {1: (0, 4096, "indx", 3), 2: (0, 4096, "sole", 0)}
        self.assertEqual(AN.rank_fragments([2, 1], geom, frags), [1, 2])   # evidence beats size


class MoreLznt1Tests(unittest.TestCase):
    def test_bad_signature(self):
        body = bytes([0x00]) + b"abcdefgh"
        chunk = (0x8000 | (len(body) - 1)).to_bytes(2, "little") + body     # signature bits 0 instead of 3
        with self.assertRaises(ValueError):
            lznt1.decompress(chunk, 8)


class NameAndTimeTests(unittest.TestCase):
    def test_surrogates_escaped(self):
        raw = "ab".encode("utf-16-le") + b"\x00\xdc" + "😀".encode("utf-16-le")
        nm = ntfs.decode_name(raw)
        self.assertEqual(nm, "ab\udc00😀")
        s = safe_name(nm, 7)
        self.assertEqual(s, "ab%uDC00😀")
        s.encode("utf-8")                                   # writable on ext4 / in the manifest
        self.assertEqual(bytes.fromhex(ntfs.name_utf16_hex(nm)), raw)

    def test_only_matches_components(self):
        self.assertTrue(EX.path_under("Users/Ali/x.txt", "Users/Ali"))
        self.assertTrue(EX.path_under("Users/Ali", "Users/Ali/"))
        self.assertFalse(EX.path_under("Users/Alice/x.txt", "Users/Ali"))

    def test_times(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "f")
            open(p, "w").close()
            before = os.stat(p).st_mtime_ns
            self.assertEqual(EX.set_times(p, ntfs.StdInfo(0, 0, 0, 0xFFFFFFFFFFFFFFFF, 0)), "time_out_of_range")
            self.assertEqual(os.stat(p).st_mtime_ns, before)              # untouched, never 1970
            self.assertIsNone(EX.set_times(p, ntfs.StdInfo(0, T0, 0, 0, 0)))
            st = os.stat(p)
            self.assertEqual(st.st_mtime_ns, ntfs.filetime_to_unix_ns(T0))
            self.assertEqual(st.st_atime_ns, ntfs.filetime_to_unix_ns(T0))  # missing atime borrows mtime

    def test_signatures(self):
        self.assertFalse(EX.signature_ok("a.jpg", b"\x00" * 32, 1000))
        self.assertTrue(EX.signature_ok("a.JPG", b"\xff\xd8\xff\xe0" + b"\x00" * 28, 1000))
        self.assertTrue(EX.signature_ok("a.xls", b"<html><body>" + b" " * 20, 1000))   # HTML saved as .xls
        self.assertIsNone(EX.signature_ok("a.dat", b"\x00" * 32, 1000))
        self.assertIsNone(EX.signature_ok("a.jpg", b"", 0))


class PiecesCursorTests(unittest.TestCase):
    def test_cursor_same_result(self):
        runs, v = [], 0
        for i in range(300):
            runs.append(ntfs.Run(v, 1000 + i * 16, 3))
            runs.append(ntfs.Run(v + 3, None, 13))
            v += 16
        starts = [r.vcn for r in runs]
        for vcn in range(0, v, 16):
            self.assertEqual(list(pieces(runs, vcn, 16)), list(pieces(runs, vcn, 16, starts)))


if __name__ == "__main__":
    unittest.main()
