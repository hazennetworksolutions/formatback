"""videofix: a moov-less carved video gets back its own index found elsewhere in the image."""
import csv
import datetime
import json
import os
import random
import shutil
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

from ntfsrecon import videofix as VF  # noqa: E402

CREATED = 3_600_000_000          # seconds since 1904 (2018)


def box(t: bytes, payload: bytes) -> bytes:
    return struct.pack(">I", 8 + len(payload)) + t + payload


def full(t: bytes, payload: bytes, ver=0) -> bytes:
    return box(t, bytes([ver, 0, 0, 0]) + payload)


def nal_sample(rng, typ, n):
    out = b""
    for _ in range(n):
        body = bytes([0x60 | typ]) + rng.randbytes(rng.randint(30, 400))
        out += struct.pack(">I", len(body)) + body
    return out


def trak(handler: bytes, fmt: bytes, sizes, chunk_offs, spc, sync=None, fixed=0):
    if fmt == b"avc1":
        entry = bytes(6) + b"\x00\x01" + bytes(70) + box(b"avcC", b"\x01\x64\x00\x1f\xff\xe1")
    else:
        entry = bytes(6) + b"\x00\x01" + bytes(20)
    stsd = full(b"stsd", struct.pack(">I", 1) + struct.pack(">I", 8 + len(entry)) + fmt + entry)
    stsc = full(b"stsc", struct.pack(">I", 1) + struct.pack(">III", 1, spc, 1))
    if fixed:
        stsz = full(b"stsz", struct.pack(">II", fixed, len(sizes)))
    else:
        stsz = full(b"stsz", struct.pack(">II", 0, len(sizes)) + b"".join(struct.pack(">I", s) for s in sizes))
    stco = full(b"stco", struct.pack(">I", len(chunk_offs)) + b"".join(struct.pack(">I", o) for o in chunk_offs))
    parts = stsd + stsc + stsz + stco
    if sync:
        parts += full(b"stss", struct.pack(">I", len(sync)) + b"".join(struct.pack(">I", x) for x in sync))
    hdlr = full(b"hdlr", b"\0\0\0\0" + handler + bytes(12) + b"\0")
    mdhd = full(b"mdhd", struct.pack(">IIII", CREATED, CREATED, 600, 6000) + b"\0\0\0\0")
    return box(b"trak", box(b"mdia", mdhd + hdlr + box(b"minf", box(b"stbl", parts))))


def make_video(seed=1, faststart=False, chunks=12, pcm=False):
    """(full file, moov-less carved file, moov) of an iPhone-like recording: ftyp qt + wide + mdat (+ moov)."""
    rng = random.Random(seed)
    ftyp = box(b"ftyp", b"qt  \x00\x00\x00\x00qt  ")
    vids, auds = [], []
    for c in range(chunks):
        vids.append([nal_sample(rng, 5 if c % 4 == 0 and i == 0 else 1, rng.randint(1, 3)) for i in range(3)])
        auds.append([rng.randbytes(4) for _ in range(500)] if pcm else
                    [rng.randbytes(rng.randint(100, 300)) for _ in range(2)])

    def build(base):
        payload, voffs, aoffs = b"", [], []
        for v, a in zip(vids, auds):
            voffs.append(base + len(payload))
            payload += b"".join(v)
            aoffs.append(base + len(payload))
            payload += b"".join(a)
        vs = [len(x) for v in vids for x in v]
        as_ = [len(x) for a in auds for x in a]
        mvhd = full(b"mvhd", struct.pack(">IIII", CREATED, CREATED, 600, 6000) + bytes(80))
        moov = box(b"moov", mvhd + trak(b"vide", b"avc1", vs, voffs, 3, sync=[1 + 12 * k for k in range(3)])
                   + trak(b"soun", b"sowt" if pcm else b"mp4a", as_, aoffs, 500 if pcm else 2,
                          fixed=4 if pcm else 0))
        return payload, moov
    head = ftyp + box(b"wide", b"")
    payload, moov = build(len(head) + 8)
    if faststart:
        payload, moov = build(len(ftyp) + len(moov) + 8)
        full_file = ftyp + moov + box(b"mdat", payload)
        carved = ftyp + box(b"wide", b"") + box(b"mdat", payload)
    else:
        full_file = head + box(b"mdat", payload) + moov
        carved = head + box(b"mdat", payload)
    return full_file, carved, moov


class VideoFix(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="vfix_")
        self.case = os.path.join(self.tmp, "case")
        self.out = os.path.join(self.tmp, "out")
        os.makedirs(self.case)
        os.makedirs(os.path.join(self.out, "CARVED", "mov"))
        self.image = os.path.join(self.tmp, "disk.img")
        with open(os.path.join(self.case, "analysis.json"), "w") as f:
            json.dump({"image": self.image}, f)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def write_image(self, *pieces):
        rng = random.Random(9)
        img = bytearray(rng.randbytes(64 << 10))
        for p in pieces:
            img += rng.randbytes(rng.randint(5000, 20000)) + p
        img += rng.randbytes(30000)
        with open(self.image, "wb") as f:
            f.write(img)

    def carved(self, name, data):
        p = os.path.join(self.out, "CARVED", "mov", name)
        with open(p, "wb") as f:
            f.write(data)
        return p

    def rows(self):
        with open(os.path.join(self.out, VF.MANIFEST), encoding="utf-8", newline="") as f:
            return list(csv.DictReader(f))

    def test_own_index_found_and_verified(self):
        full_file, carved, moov = make_video()
        _f2, _c2, other = make_video(seed=2)
        self.write_image(other, moov)
        self.carved("f0001.mov", carved)
        s = VF.videofix(self.case, self.out, log=lambda *a: None)
        self.assertEqual((s["VERIFIED"], s["no_match"]), (1, 0), s)
        r = self.rows()[0]
        self.assertEqual(r["status"], "VERIFIED")
        out = os.path.join(self.out, r["output"])
        with open(out, "rb") as f:
            self.assertEqual(f.read(), full_file)               # exactly the original recording
        when = (VF._EPOCH_1904 + datetime.timedelta(seconds=CREATED)).strftime("%Y%m%d_%H%M%S")
        self.assertEqual(r["output"], f"{VF.OUT_DIR}/f0001_{when}.mov")
        self.assertEqual(int(os.path.getmtime(out)), int(VF._EPOCH_1904.timestamp()) + CREATED)

    def test_index_across_read_boundaries(self):
        saved = VF.READ
        VF.READ = 1000                                           # the moov box spans many reads
        try:
            _full, carved, moov = make_video(seed=8)
            self.write_image(moov)
            self.carved("f0007.mov", carved)
            s = VF.videofix(self.case, self.out, log=lambda *a: None, rescan=True)
        finally:
            VF.READ = saved
        self.assertEqual(s["VERIFIED"], 1, s)

    def test_pcm_audio_with_fixed_sample_size(self):
        full_file, carved, moov = make_video(seed=10, pcm=True)
        m = VF.Moov(moov)
        self.assertEqual(m.tracks[1].fixed, 4)
        self.write_image(moov)
        self.carved("f0008.mov", carved)
        s = VF.videofix(self.case, self.out, log=lambda *a: None)
        self.assertEqual(s["VERIFIED"], 1, s)
        with open(os.path.join(self.out, self.rows()[0]["output"]), "rb") as f:
            self.assertEqual(f.read(), full_file)

    def _fragmented(self, seed, pieces_at, cut_points):
        """Image holding a recording in pieces; the carved file is its first piece + what follows on disk."""
        full_file, carved, _moov = make_video(seed=seed, chunks=40)
        rng = random.Random(seed)
        img = bytearray(rng.randbytes(8 << 20))
        bounds = [0] + cut_points + [len(full_file)]
        for (a, b), at in zip(zip(bounds, bounds[1:]), pieces_at):
            img[at:at + (b - a)] = full_file[a:b]
        with open(self.image, "wb") as f:
            f.write(img)
        d = pieces_at[0]
        p = self.carved("f%d.mov" % d, bytes(img[d:d + len(carved)]))
        with open(os.path.join(self.out, "CARVED.manifest.csv"), "w", encoding="utf-8", newline="") as f:
            w = csv.writer(f)
            w.writerow(["status", "path", "ext", "size", "offset", "sha256", "photorec_name", "note"])
            w.writerow(["KEPT", os.path.relpath(p, self.out).replace(os.sep, "/"), "mov", len(carved), d, "", "", ""])
        return full_file

    def test_video_in_pieces_is_put_together(self):
        full_file = self._fragmented(11, [409600, 2 << 20, 1 << 20], [32768, 65536])
        s = VF.videofix(self.case, self.out, log=lambda *a: None)
        self.assertEqual(s["REASSEMBLED"], 1, (s, self.rows()))
        r = self.rows()[0]
        self.assertIn("3", r["note"])
        self.assertEqual(r["video_ok"], r["video_samples"])
        with open(os.path.join(self.out, r["output"]), "rb") as f:
            self.assertEqual(f.read(), full_file)

    def test_many_random_splits_are_exact_or_flagged(self):
        """Splits on 4 KiB borders (NTFS clusters): every result is the original byte for byte; anything
        not certain says so in its note. Never a silent wrong file."""
        for seed in range(12):
            rng = random.Random(seed)
            full_file, carved, _m = make_video(seed=400 + seed, chunks=60)
            n = rng.randint(1, 3)
            cuts = [c * 4096 for c in sorted(rng.sample(range(2, len(full_file) // 4096 - 1), n))]
            slots = rng.sample(range(100, 1900, 150), n + 1)
            at = [slots[0] * 4096] + [slots[k] * 4096 + cuts[k - 1] % 4096 for k in range(1, n + 1)]
            img = bytearray(random.Random(seed).randbytes(8 << 20))
            bounds = [0] + cuts + [len(full_file)]
            for (a, b), p0 in zip(zip(bounds, bounds[1:]), at):
                img[p0:p0 + (b - a)] = full_file[a:b]
            with open(self.image, "wb") as f:
                f.write(img)
            shutil.rmtree(self.out)
            os.makedirs(os.path.join(self.out, "CARVED", "mov"))
            p = self.carved("f%d.mov" % at[0], bytes(img[at[0]:at[0] + len(carved)]))
            with open(os.path.join(self.out, "CARVED.manifest.csv"), "w", encoding="utf-8", newline="") as f:
                w = csv.writer(f)
                w.writerow(["status", "path", "ext", "size", "offset", "sha256", "photorec_name", "note"])
                w.writerow(["KEPT", os.path.relpath(p, self.out).replace(os.sep, "/"), "mov", len(carved), at[0],
                            "", "", ""])
            VF.videofix(self.case, self.out, log=lambda *a: None)
            r = self.rows()[0]
            self.assertEqual(r["status"], "REASSEMBLED", (seed, r))
            with open(os.path.join(self.out, r["output"]), "rb") as f:
                same = f.read() == full_file
            self.assertTrue(same or "may be off" in r["note"] or "yanlış olabilir" in r["note"], (seed, r))

    def test_earlier_photorec_copy_finds_its_place_by_name(self):
        full_file = self._fragmented(13, [409600, 2 << 20], [32768])
        # the carved copy is not in CARVED but in a recup_dir an earlier run saved: offset only in its name
        src = os.path.join(self.out, "CARVED", "mov", "f409600.mov")
        dst = os.path.join(self.out, "VOL3_current", "recup_dir.4", "f%d.mov" % (409600 // 512))
        os.makedirs(os.path.dirname(dst))
        os.replace(src, dst)
        os.remove(os.path.join(self.out, "CARVED.manifest.csv"))
        s = VF.videofix(self.case, self.out, log=lambda *a: None)
        self.assertEqual(s["REASSEMBLED"], 1, (s, self.rows()))
        with open(os.path.join(self.out, self.rows()[0]["output"]), "rb") as f:
            self.assertEqual(f.read(), full_file)

    def test_piece_too_far_away_stays_suspect(self):
        self._fragmented(12, [409600, 7 << 20], [32768])
        saved = VF.NEAR, VF.FAR
        VF.NEAR, VF.FAR = 1 << 20, 2 << 20                        # the second piece is 6.6 MB away
        try:
            s = VF.videofix(self.case, self.out, log=lambda *a: None)
        finally:
            VF.NEAR, VF.FAR = saved
        self.assertEqual((s["REASSEMBLED"], s["SUSPECT"]), (0, 1), s)

    def test_far_piece_found_by_the_wide_search(self):
        full_file = self._fragmented(14, [409600, 7 << 20], [32768])
        saved = VF.NEAR
        VF.NEAR = 1 << 20                                         # not in the near window, but within FAR
        try:
            s = VF.videofix(self.case, self.out, log=lambda *a: None)
        finally:
            VF.NEAR = saved
        self.assertEqual(s["REASSEMBLED"], 1, s)
        with open(os.path.join(self.out, self.rows()[0]["output"]), "rb") as f:
            self.assertEqual(f.read(), full_file)

    def test_intact_copy_already_recovered(self):
        full_file, carved, moov = make_video(seed=15, chunks=30)
        self.write_image(moov)
        self.carved("f0009.mov", carved)
        named = os.path.join(self.out, "VOL2_current", "DCIM", "120APPLE", "IMG_0001.MOV")
        os.makedirs(os.path.dirname(named))
        with open(named, "wb") as f:
            f.write(full_file)
        s = VF.videofix(self.case, self.out, log=lambda *a: None)
        self.assertEqual((s["DUPLICATE"], s["VERIFIED"]), (1, 0), s)
        r = self.rows()[0]
        self.assertEqual((r["status"], r["output"]), ("DUPLICATE", "VOL2_current/DCIM/120APPLE/IMG_0001.MOV"))
        self.assertEqual([x for x in os.listdir(os.path.join(self.out, VF.OUT_DIR)) if x.endswith(".mov")], [])
        stale = os.path.join(self.out, VF.OUT_DIR, "f0009_old_deneme.mov")    # left by an earlier run
        with open(stale, "wb") as f:
            f.write(b"x")
        VF.videofix(self.case, self.out, log=lambda *a: None)
        self.assertFalse(os.path.exists(stale))
        self.assertTrue(os.path.exists(named))
        # a damaged "copy" does not count
        os.remove(os.path.join(self.out, VF.MANIFEST))
        later = [a for a, _s, _n, _h in VF._video_samples(VF.Moov(moov), 0) if a > VF.COPY_KEY + 64]
        with open(named, "r+b") as f:                         # break one frame's NAL length (past the key bytes)
            f.seek(later[0])
            f.write(b"\xff\xff\xff\xff")
        s = VF.videofix(self.case, self.out, log=lambda *a: None)
        self.assertEqual((s["DUPLICATE"], s["VERIFIED"]), (0, 1), s)

    def test_index_of_another_video_with_same_size_is_not_verified(self):
        _f, carved, _moov = make_video(seed=3)
        # same total size, different sample boundaries: the NAL chains do not add up
        _f4, _c4, decoy = make_video(seed=3)
        m = VF.Moov(decoy)
        t = m.tracks[0]
        b = bytearray(decoy)
        p = decoy.find(b"stsz")
        n = struct.unpack_from(">I", b, p + 12)[0]
        s0, s1 = struct.unpack_from(">II", b, p + 16)
        struct.pack_into(">II", b, p + 16, s0 + 7, s1 - 7)       # move a boundary by 7 bytes
        self.assertEqual(n, len(t.sizes))
        self.write_image(bytes(b))
        self.carved("f0002.mov", carved)
        s = VF.videofix(self.case, self.out, log=lambda *a: None)
        self.assertEqual(s["VERIFIED"], 0, s)
        self.assertEqual(s["SUSPECT"], 1, s)
        self.assertIn("video", self.rows()[0]["note"])

    def test_cut_short_file_is_partial(self):
        _full, carved, moov = make_video(seed=4)
        self.write_image(moov)
        self.carved("f0003.mov", carved[:-500])
        s = VF.videofix(self.case, self.out, log=lambda *a: None)
        self.assertEqual(s["PARTIAL"], 1, s)
        note = self.rows()[0]["note"]
        self.assertTrue("cut short" in note or "kesik" in note, note)

    def test_faststart_index_is_shifted(self):
        _full, carved, moov = make_video(seed=5, faststart=True)
        self.write_image(moov)
        self.carved("f0004.mp4", carved)
        s = VF.videofix(self.case, self.out, log=lambda *a: None)
        self.assertEqual(s["VERIFIED"], 1, s)
        out = os.path.join(self.out, self.rows()[0]["output"])
        with open(out, "rb") as f:
            data = f.read()
        i = data.rfind(b"moov") - 4
        m = VF.Moov(data[i:])
        for t in m.tracks:                                       # every sample of the result points at its data
            for o, sz in t.samples():
                if t.fmt == b"avc1":
                    self.assertTrue(VF._nal_ok(data[o:o + sz], 4, False))
                self.assertLessEqual(o + sz, i)

    def test_no_index_on_disk(self):
        _full, carved, _moov = make_video(seed=6)
        self.write_image()
        self.carved("f0005.mov", carved)
        s = VF.videofix(self.case, self.out, log=lambda *a: None)
        self.assertEqual((s["moovless"], s["no_match"]), (1, 1), s)
        made = [x for x in os.listdir(os.path.join(self.out, VF.OUT_DIR)) if not x.endswith(".json")]
        self.assertEqual(made, [])

    def test_sources_are_not_changed(self):
        _full, carved, moov = make_video(seed=7)
        self.write_image(moov)
        p = self.carved("f0006.mov", carved)
        before = (os.path.getsize(self.image), os.path.getmtime(self.image), os.path.getmtime(p))
        VF.videofix(self.case, self.out, log=lambda *a: None)
        with open(p, "rb") as f:
            self.assertEqual(f.read(), carved)
        self.assertEqual(before, (os.path.getsize(self.image), os.path.getmtime(self.image), os.path.getmtime(p)))


if __name__ == "__main__":
    unittest.main()
