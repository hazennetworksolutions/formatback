"""secim: personal, checked, deduplicated files gathered as links; junk and damaged files left out."""
import csv
import hashlib
import os
import random
import shutil
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

from ntfsrecon import secim as S  # noqa: E402

MFIELDS = ["status", "path", "is_dir", "size", "sha256", "si_modified"]


def jpeg(seed, year=None, n=80_000):
    body = random.Random(seed).randbytes(n)
    exif = b"Exif\x00\x00" + (b"\x90\x03" + f"{year}:06:01 12:00:00".encode() if year else b"")
    return b"\xff\xd8\xff\xe1" + len(exif).to_bytes(2, "big") + exif + body + b"\xff\xd9"


class Secim(unittest.TestCase):
    def setUp(self):
        self.out = tempfile.mkdtemp(prefix="secim_")
        self.manifests, self.checks = {}, []

    def tearDown(self):
        shutil.rmtree(self.out)

    def put(self, tag, rel, data, check="ok", mod="2018-05-01 10:00:00", detail=""):
        p = os.path.join(self.out, tag, *rel.split("/"))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)
        sha = hashlib.sha256(data).hexdigest()
        if tag == "CARVED":
            self.manifests.setdefault("CARVED", []).append(
                dict(status="KEPT", path=f"CARVED/{rel}", ext=rel.rsplit(".", 1)[-1], size=len(data), sha256=sha))
            self.checks.append(dict(source="carved", path=f"CARVED/{rel}", check=check, detail=detail))
        else:
            self.manifests.setdefault(tag, []).append(dict(status="OK", path=rel, is_dir="0", size=len(data),
                                                           sha256=sha, si_modified=mod))
            self.checks.append(dict(source="named", path=f"{tag}/{rel}", check=check, detail=detail))
        return p

    def write_lists(self):
        for tag, rows in self.manifests.items():
            if tag == "CARVED":
                fn, fields = "CARVED.manifest.csv", ["status", "path", "ext", "size", "sha256"]
            else:
                fn, fields = f"{tag}.manifest.csv", MFIELDS
            with open(os.path.join(self.out, fn), "w", encoding="utf-8", newline="") as f:
                w = csv.DictWriter(f, fields)
                w.writeheader()
                w.writerows(rows)
        with open(os.path.join(self.out, "validation.csv"), "w", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, ["source", "path", "check", "detail"])
            w.writeheader()
            w.writerows(self.checks)

    def test_selection(self):
        photo = jpeg(1, 2017)
        live = self.put("VOL2_current", "Kisi/DCIM/120APPLE/IMG_0001.JPG", photo)
        self.put("VOL3_current", "$DELETED/recup_dir.4/f123.jpg", photo)          # earlier PhotoRec copy
        self.put("CARVED", "jpg/f999.jpg", photo)                              # and carved again
        self.put("VOL6_old", "Windows/Web/Wallpaper/img0.jpg", jpeg(2, 2015))  # Windows
        self.put("VOL6_old", "Users/x/AppData/Local/cache/c.jpg", jpeg(3))     # cache
        self.put("VOL2_current", "Kisi/icon.png", b"\x89PNG" + bytes(2000))       # tiny icon
        self.put("VOL2_current", "Kisi/bozuk.jpg", jpeg(4, 2016), check="corrupt")  # damaged
        self.put("VOL2_current", "Kisi/Belgeler/ozgecmis.docx", b"PK" + bytes(9000), mod="2020-02-02 10:00:00")
        self.put("VOL2_current", "Kisi/Video/dugun.mp4", bytes(300_000), mod="2019-07-07 10:00:00")
        self.put("CARVED", "jpg/f555.jpg", jpeg(5, 2013))                      # carved, only copy
        self.put("VOL2_current", "Kisi/Program.dll", bytes(90_000))               # not a personal type
        self.write_lists()
        s = S.secim(self.out, log=lambda *a: None)
        self.assertEqual((s["Photos"], s["Documents"], s["Video"]), (2, 1, 1), s)
        self.assertEqual((s["junk"], s["small"], s["not_ok"], s["duplicates_skipped"]), (2, 1, 1, 2), s)
        root = os.path.join(self.out, S.ROOT)
        files = sorted(os.path.relpath(os.path.join(dp, f), root).replace(os.sep, "/")
                       for dp, _d, fs in os.walk(root) for f in fs)
        self.assertEqual(files, ["Documents/2020/ozgecmis.docx", "LIST.csv", "Photos/Camera/2017/IMG_0001.JPG",
                                 "Photos/Other/2013/f555.jpg", "Video/Other/2019/dugun.mp4", "summary.json"])
        self.assertEqual((s["Photos_Camera"], s["Photos_Other"], s["Video_Other"]), (1, 1, 1), s)
        linked = os.path.join(root, "Photos", "Camera", "2017", "IMG_0001.JPG")
        self.assertTrue(os.path.samefile(linked, live))                       # a link, not a copy
        with open(os.path.join(root, S.LIST), encoding="utf-8") as f:
            rows = {r["file"]: r for r in csv.DictReader(f)}
        k = "Photos/Camera/2017/IMG_0001.JPG"
        self.assertEqual(rows[k]["source"], "VOL2_current/Kisi/DCIM/120APPLE/IMG_0001.JPG")
        self.assertIn("recup_dir.4", rows[k]["same_file_also_in"])
        # running again rebuilds the folder and never touches the recovered files
        S.secim(self.out, log=lambda *a: None)
        self.assertTrue(os.path.isfile(live))


class Partial(Secim):
    def test_partial_files(self):
        intact = jpeg(10, 2017)
        self.put("VOL2_current", "Kisi/DCIM/101APPLE/IMG_0100.JPG", intact)
        damaged_copy = bytearray(intact)
        damaged_copy[-5000:] = bytes(5000)                       # same shot (same EXIF), other bytes
        self.put("VOL3_current", "$DELETED/recup_dir.2/f1.jpg", bytes(damaged_copy), check="truncated")
        self.put("VOL2_current", "masaustu2/Nokia 037.JPG", jpeg(11, 2013), check="truncated",
                 detail="no EOI (file ends in scan 1)")
        self.put("VOL2_current", "Kisi/late.jpg", jpeg(12, 2016, n=400_000), check="corrupt",
                 detail="offset 300000: invalid marker FF05 in the image data (foreign data mixed in)")
        self.put("VOL2_current", "Kisi/early.jpg", jpeg(13, 2016, n=400_000), check="corrupt",
                 detail="offset 2000: invalid marker FF05 in the image data (foreign data mixed in)")
        self.put("VOL2_current", "Kisi/sarki.flac", bytes(900_000), check="truncated", mod="2014-01-01 10:00:00")
        self.put("VOL2_current", "Kisi/klip.mp4", bytes(900_000), check="truncated")   # no moov: does not play
        self.write_lists()
        s = S.secim(self.out, log=lambda *a: None)
        root = os.path.join(self.out, S.ROOT)
        files = sorted(os.path.relpath(os.path.join(dp, f), root).replace(os.sep, "/")
                       for dp, _d, fs in os.walk(root) for f in fs if not f.endswith((".csv", ".json")))
        self.assertEqual(files, ["Audio/Partial/2014/sarki.flac", "Photos/Camera/2017/IMG_0100.JPG",
                                 "Photos/Partial/2013/Nokia 037.JPG", "Photos/Partial/2016/late.jpg"])
        self.assertEqual((s["Photos_Partial"], s["Audio_Partial"], s["partial_copy_of_intact"]), (2, 1, 1), s)

    def test_selection(self):
        pass


class Camera(unittest.TestCase):
    def test_exif_make(self):
        def exif(bo):
            e = "<" if bo == b"II" else ">"
            make, model = b"Apple\x00", b"iPhone 6s Plus\x00"
            ifd = struct.pack(e + "H", 2)
            base = 8 + 2 + 24 + 4
            ifd += struct.pack(e + "HHII", 0x010F, 2, len(make), base)
            ifd += struct.pack(e + "HHII", 0x0110, 2, len(model), base + len(make)) + bytes(4)
            tiff = bo + struct.pack(e + "HI", 42, 8) + ifd + make + model
            return b"\xff\xd8\xff\xe1" + struct.pack(">H", len(tiff) + 8) + b"Exif\x00\x00" + tiff
        self.assertEqual(S._exif_make(exif(b"II")), "Apple iPhone 6s Plus")
        self.assertEqual(S._exif_make(exif(b"MM")), "Apple iPhone 6s Plus")
        self.assertEqual(S._exif_make(jpeg(1, 2017)), "")

    def test_phone_import_folders_and_names(self):
        yes = ["VOL2_current/Kisi/2020-01-13/a.jpg", "VOL2_current/Kisi/23.08.2020 iphone/x/b.jpg",
               "VOL2_current/Kisi/iPhone 7/c.jpg", "VOL2_current/appdate/Origin/ydk/IMG_4521.JPG",
               "VOL2_current/x/IMG_E0012.jpg", "VOL2_current/x/VID_20190101_101010.mp4", "VOL2_current/x/20190505_121212.jpg",
               "VOL2_current/x/WhatsApp Image 2020-01-01 at 10.00.00.jpeg"]
        no = ["VOL2_current/Muzik/Tarkan - Discography/1997 - Olurum/kapak.jpg",
              "VOL2_current/Documents/Euro Truck Simulator 2/music/klip.mp4", "CARVED/jpg/f123.jpg",
              "VOL2_current/Oyunlar/Imagery/imgpack.jpg", "VOL2_current/x/2020 tatil planı.jpg"]
        for r in yes:
            self.assertTrue(S._from_camera("Photos", "/nonexistent", r), r)
        for r in no:
            self.assertFalse(S._from_camera("Photos", "/nonexistent", r), r)

    def test_video_tags(self):
        d = tempfile.mkdtemp(prefix="secv_")
        try:
            def mov(meta, brand=b"qt  "):
                ftyp = struct.pack(">I", 20) + b"ftyp" + brand + bytes(4) + brand
                moov = struct.pack(">I", 8 + len(meta)) + b"moov" + meta
                return ftyp + struct.pack(">I", 16) + b"mdat" + bytes(8) + moov
            p = os.path.join(d, "a.mov")
            for data, want in ((mov(b"....com.apple.quicktime.model iPhone"), True), (mov(b"....Lavf58"), False),
                               (mov(b"", b"3gp4"), True)):
                with open(p, "wb") as f:
                    f.write(data)
                self.assertEqual(S._video_from_camera(p), want)
        finally:
            shutil.rmtree(d)


if __name__ == "__main__":
    unittest.main()
