"""Self-checks for build_synthetic.py: the images must be valid NTFS and agree with their ground truth.

Run:  python3 -m unittest discover -s tools/tests -p 'test_builder*.py'
The parser below is written from the spec again (not imported from the builder) so the two cross-check.
"""
import hashlib
import json
import os
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import build_synthetic as bs  # noqa: E402

SEED = 1
_CACHE = {}


def get(scenario):
    if scenario not in _CACHE:
        disk, truth = bs.build_disk(scenario, SEED)
        # the truth must survive a JSON round trip unchanged
        truth = json.loads(json.dumps(truth, ensure_ascii=False))
        _CACHE[scenario] = (bytes(disk.buf), truth)
    return _CACHE[scenario]


# --------------------------------------------------------------------------- independent parser

def u16(b, o): return struct.unpack_from("<H", b, o)[0]
def u32(b, o): return struct.unpack_from("<I", b, o)[0]
def u64(b, o): return struct.unpack_from("<Q", b, o)[0]


class FixupError(ValueError):
    pass


def unfixup(raw):
    b = bytearray(raw)
    usa_ofs, usa_cnt = u16(b, 4), u16(b, 6)
    if usa_cnt != len(b) // 512 + 1:
        raise FixupError(f"usa count {usa_cnt} for {len(b)} bytes")
    usn = bytes(b[usa_ofs:usa_ofs + 2])
    for i in range(1, usa_cnt):
        end = i * 512 - 2
        if bytes(b[end:end + 2]) != usn:
            raise FixupError(f"sector {i - 1} fixup mismatch")
        b[end:end + 2] = b[usa_ofs + 2 * i:usa_ofs + 2 * i + 2]
    return bytes(b)


def runlist(b, off, end):
    out, lcn = [], 0
    while off < end:
        h = b[off]
        if h == 0:
            return out
        nl, no = h & 15, h >> 4
        assert 1 <= nl <= 8 and no <= 8, hex(h)
        n = int.from_bytes(b[off + 1:off + 1 + nl], "little")
        if no:
            lcn += int.from_bytes(b[off + 1 + nl:off + 1 + nl + no], "little", signed=True)
            out.append((lcn, n))
        else:
            out.append((None, n))
        off += 1 + nl + no
    raise AssertionError("runlist not terminated")


class Attr:
    pass


def parse_record(raw):
    if raw[:4] != b"FILE":
        raise ValueError("no FILE signature")
    if u16(raw, 4) != 0x30:
        raise ValueError("USA offset")
    b = unfixup(raw)
    r = dict(lsn=u64(b, 8), seq=u16(b, 0x10), link=u16(b, 0x12), first=u16(b, 0x14), flags=u16(b, 0x16),
             used=u32(b, 0x18), alloc=u32(b, 0x1C), base=u64(b, 0x20), next_id=u16(b, 0x28), recno=u32(b, 0x2C))
    assert r["first"] == 0x38 and r["alloc"] == 1024 and r["used"] <= 1024 and r["used"] % 8 == 0
    attrs, off, ids = [], r["first"], set()
    while True:
        t = u32(b, off)
        if t == 0xFFFFFFFF:
            break
        a = Attr()
        a.type, a.len = t, u32(b, off + 4)
        assert a.len >= 0x18 and a.len % 8 == 0 and off + a.len <= r["used"], (hex(t), a.len)
        a.nonres, nlen, noff, a.flags, a.id = b[off + 8], b[off + 9], u16(b, off + 10), u16(b, off + 12), u16(b, off + 14)
        a.name = b[off + noff:off + noff + 2 * nlen].decode("utf-16-le")
        assert a.id < r["next_id"] and a.id not in ids
        ids.add(a.id)
        if not a.nonres:
            vlen, voff = u32(b, off + 16), u16(b, off + 20)
            assert voff + vlen <= a.len
            a.value = b[off + voff:off + voff + vlen]
        else:
            a.svcn, a.lvcn, roff, a.cu = u64(b, off + 16), u64(b, off + 24), u16(b, off + 32), u16(b, off + 34)
            a.alloc, a.real, a.init = u64(b, off + 40), u64(b, off + 48), u64(b, off + 56)
            a.runs = runlist(b, off + roff, off + a.len)
            assert a.lvcn - a.svcn + 1 == sum(n for _, n in a.runs)
        attrs.append(a)
        off += a.len
    assert off + 8 <= r["used"]
    r["attrs"] = attrs
    return r


def parse_fn(v):
    parent, cr, m, mft, a, alloc, real, flags, _, nlen, ns = struct.unpack_from("<QQQQQQQIIBB", v, 0)
    return dict(parent=parent, times=(cr, m, mft, a), alloc=alloc, real=real, flags=flags, ns=ns,
                name=v[0x42:0x42 + 2 * nlen].decode("utf-16-le"))


def parse_boot(b):
    assert b[3:11] == b"NTFS    " and b[510:512] == b"\x55\xaa"
    bps, spc = u16(b, 0x0B), b[0x0D]
    cs = bps * spc
    c = struct.unpack_from("<b", b, 0x40)[0]
    rec = c * cs if c > 0 else 1 << -c
    ci = struct.unpack_from("<b", b, 0x44)[0]
    idx = ci * cs if ci > 0 else 1 << -ci
    return dict(bps=bps, cs=cs, hidden=u32(b, 0x1C), total=u64(b, 0x28), mft=u64(b, 0x30), mirr=u64(b, 0x38),
                rec=rec, idx=idx, serial=u64(b, 0x48))


def entries_of(b, start, end):
    """Index entries between start and end -> list of dict."""
    out, off = [], start
    while off < end:
        ref, ln, kl, fl = struct.unpack_from("<QHHI", b, off)
        e = dict(ref=ref, flags=fl, key=b[off + 16:off + 16 + kl] if kl else None,
                 sub=u64(b, off + ln - 8) if fl & 1 else None)
        out.append(e)
        if fl & 2:
            return out
        assert ln >= 0x10 and ln % 8 == 0
        off += ln
    raise AssertionError("index entries not terminated")


class Image:
    """Read-only view of one NTFS volume inside an image."""

    def __init__(self, img, start, cs):
        self.img, self.start, self.cs = img, start, cs

    def off(self, lcn):
        return self.start + lcn * self.cs

    def read_runs(self, runs, size, init=None):
        out = bytearray()
        for lcn, n in runs:
            if lcn is None:
                out += bytes(n * self.cs)
            else:
                out += self.img[self.off(lcn):self.off(lcn + n)]
        out = out[:size]
        if init is not None and init < size:
            out[init:] = bytes(size - init)
        assert len(out) == size
        return bytes(out)


def lznt1_decompress(buf, limit=65536):
    """LZNT1 (MS-XCA 2.5) decoder, written independently of the builder's encoder."""
    out = bytearray()
    pos = 0
    while pos + 2 <= len(buf) and len(out) < limit:
        h = u16(buf, pos)
        pos += 2
        if h == 0:
            break
        assert (h >> 12) & 7 == 3, hex(h)
        size = (h & 0xFFF) + 1
        chunk = buf[pos:pos + size]
        pos += size
        if len(out) % 4096:
            out += bytes(4096 - len(out) % 4096)  # previous chunk decoded short: pad to chunk boundary
        if not h & 0x8000:
            assert size == 4096
            out += chunk
            continue
        start, i = len(out), 0
        while i < len(chunk):
            flags = chunk[i]
            i += 1
            for bit in range(8):
                if i >= len(chunk):
                    break
                if (flags >> bit) & 1:
                    tok = u16(chunk, i)
                    i += 2
                    p = len(out) - start
                    shift, x = 12, p - 1
                    while x >= 0x10:
                        shift -= 1
                        x >>= 1
                    disp, ln = (tok >> shift) + 1, (tok & ((1 << shift) - 1)) + 3
                    assert 0 < disp <= p
                    for _ in range(ln):
                        out.append(out[-disp])
                else:
                    out.append(chunk[i])
                    i += 1
    return bytes(out[:limit]).ljust(limit, b"\0")


def decompress_runs(V, runs, size):
    """Compressed $DATA (compression unit 4 = 16 clusters) -> plain bytes."""
    vmap = []
    for lcn, n in runs:
        vmap += [lcn + k if lcn is not None else None for k in range(n)] if lcn is not None else [None] * n
    out = bytearray()
    for u in range(0, len(vmap), 16):
        cl = vmap[u:u + 16]
        real = [c for c in cl if c is not None]
        if not real:
            out += bytes(16 * V.cs)
        elif len(real) == 16:
            out += b"".join(V.img[V.off(c):V.off(c + 1)] for c in cl)
        else:
            assert cl[:len(real)] == real, "compressed unit must start with its stored clusters"
            raw = b"".join(V.img[V.off(c):V.off(c + 1)] for c in real)
            out += lznt1_decompress(raw, 16 * V.cs)
    return bytes(out[:size])


def data_of(img_view, rec, ext_records=()):
    """Unnamed $DATA of a base record (+ extension records): returns (bytes, runs, resident?)."""
    parts = [a for a in rec["attrs"] if a.type == 0x80 and a.name == ""]
    for er in ext_records:
        parts += [a for a in er["attrs"] if a.type == 0x80 and a.name == ""]
    if len(parts) == 1 and not parts[0].nonres:
        return parts[0].value, [], True
    parts.sort(key=lambda a: a.svcn)
    first = parts[0]
    assert first.svcn == 0
    runs, vcn = [], 0
    for p in parts:
        assert p.svcn == vcn, (p.svcn, vcn)
        runs += p.runs
        vcn = p.lvcn + 1
    if first.flags & 0x0001:
        return decompress_runs(img_view, runs, first.real), runs, False
    return img_view.read_runs(runs, first.real, first.init), runs, False


def walk_volume(tc, img, vt):
    """Full walk of an intact volume from its boot sector. Returns {recno: (record, path)}."""
    start, cs = vt["start"], vt["cluster_size"]
    bs0 = parse_boot(img[start:start + 512])
    tc.assertEqual(bs0["cs"], cs)
    tc.assertEqual(bs0["rec"], 1024)
    tc.assertEqual(bs0["idx"], 4096)
    tc.assertEqual(bs0["mft"], vt["mft_lcn"])
    tc.assertEqual(bs0["total"], vt["total_sectors"])
    tc.assertEqual(bs0["hidden"], start // 512)
    bk = vt["backup_boot_offset"]
    tc.assertEqual(img[bk:bk + 512], img[start:start + 512], "backup boot sector differs")
    V = Image(img, start, cs)
    r0 = parse_record(img[V.off(bs0["mft"]):V.off(bs0["mft"]) + 1024])
    tc.assertEqual(r0["recno"], 0)
    mdata = [a for a in r0["attrs"] if a.type == 0x80][0]
    tc.assertEqual([[l, n] for l, n in mdata.runs], vt["mft_extents"])
    nrec = mdata.real // 1024
    mft = V.read_runs(mdata.runs, mdata.real)
    recs = {}
    for i in range(nrec):
        raw = mft[i * 1024:(i + 1) * 1024]
        r = parse_record(raw)
        tc.assertEqual(r["recno"], i, "record number at 0x2C")
        recs[i] = r
    # $MFTMirr = first 4 records
    m1 = [a for a in recs[1]["attrs"] if a.type == 0x80][0]
    tc.assertEqual(V.read_runs(m1.runs, 4096), mft[:4096], "$MFTMirr")
    # $MFT bitmap agrees with in-use flags
    mb = [a for a in r0["attrs"] if a.type == 0xB0][0]
    mbits = V.read_runs(mb.runs, mb.real)
    for i, r in recs.items():
        if r["flags"] & 1:
            tc.assertTrue(mbits[i // 8] >> (i % 8) & 1, f"mft bitmap bit {i}")
    # cluster bitmap = union of all non-resident runs of in-use records
    used = bytearray(vt["clusters"])
    for i, r in recs.items():
        if not r["flags"] & 1:
            continue
        for a in r["attrs"]:
            if a.nonres:
                for lcn, n in a.runs:
                    if lcn is not None:
                        for c in range(lcn, lcn + n):
                            tc.assertFalse(used[c], f"cluster {c} claimed twice (rec {i})")
                            used[c] = 1
    bmattr = [a for a in recs[6]["attrs"] if a.type == 0x80][0]
    bm = V.read_runs(bmattr.runs, bmattr.real)
    for c in range(vt["clusters"]):
        if (bm[c >> 3] >> (c & 7)) & 1 != used[c]:
            tc.fail(f"$Bitmap bit {c} = {(bm[c >> 3] >> (c & 7)) & 1}, records say {used[c]}")
    # $UpCase sanity
    up = [a for a in recs[10]["attrs"] if a.type == 0x80][0]
    upd = V.read_runs(up.runs, up.real)
    tc.assertEqual(u16(upd, 2 * ord("a")), ord("A"))
    tc.assertEqual(u16(upd, 2 * ord("ş")), ord("Ş"))
    # paths via $FILE_NAME parent refs
    paths = {5: ""}

    def path_of(i, depth=0):
        if i in paths:
            return paths[i]
        r = recs[i]
        fns = [parse_fn(a.value) for a in r["attrs"] if a.type == 0x30]
        fn = next((f for f in fns if f["ns"] != 2), fns[0])
        p = fn["parent"]
        pr, ps = p & 0xFFFFFFFFFFFF, p >> 48
        tc.assertEqual(recs[pr]["seq"], ps, f"parent seq of rec {i}")
        tc.assertLess(depth, 64)
        pp = path_of(pr, depth + 1)
        paths[i] = (pp + "/" if pp else "") + fn["name"]
        return paths[i]

    for i, r in recs.items():
        if r["flags"] & 1 and r["base"] == 0 and i >= 16 and any(a.type == 0x30 for a in r["attrs"]):
            path_of(i)
    # every directory's index lists exactly its children
    children = {}
    for i, r in recs.items():
        if r["flags"] & 1 and r["base"] == 0 and any(a.type == 0x30 for a in r["attrs"]):
            for a in r["attrs"]:
                if a.type == 0x30:
                    f = parse_fn(a.value)
                    if i == 5:
                        continue
                    children.setdefault(f["parent"] & 0xFFFFFFFFFFFF, set()).add((f["name"], i))
    children.setdefault(5, set()).add((".", 5))
    for i, r in recs.items():
        if r["flags"] & 3 == 3 and any(a.type == 0x90 and a.name == "$I30" for a in r["attrs"]):
            got = index_names(tc, V, img, r, i)
            tc.assertEqual(set(got), children.get(i, set()), f"index of dir rec {i}")
    return recs, paths


def index_names(tc, V, img, r, recno):
    ir = [a for a in r["attrs"] if a.type == 0x90 and a.name == "$I30"][0].value
    tc.assertEqual(u32(ir, 0), 0x30)
    tc.assertEqual(u32(ir, 4), 1)
    tc.assertEqual(u32(ir, 8), 4096)
    first, ilen = u32(ir, 16), u32(ir, 20)
    root = entries_of(ir, 16 + first, 16 + ilen)
    ia = [a for a in r["attrs"] if a.type == 0xA0 and a.name == "$I30"]
    blocks = {}
    if ia:
        ia = ia[0]
        bmp = [a for a in r["attrs"] if a.type == 0xB0 and a.name == "$I30"][0].value
        raw = V.read_runs(ia.runs, ia.real)
        cpb = max(1, 4096 // V.cs)
        for bi in range(ia.real // 4096):
            if not (bmp[bi // 8] >> (bi % 8)) & 1:
                continue
            blk = raw[bi * 4096:(bi + 1) * 4096]
            tc.assertEqual(blk[:4], b"INDX")
            tc.assertEqual((u16(blk, 4), u16(blk, 6)), (0x28, 9))
            b = unfixup(blk)
            tc.assertEqual(u64(b, 0x10), bi * cpb, "INDX VCN field")
            f0, il = u32(b, 0x18), u32(b, 0x1C)
            tc.assertEqual(u32(b, 0x20), 4096 - 0x18)
            blocks[bi * cpb] = (b[0x24] & 1, entries_of(b, 0x18 + f0, 0x18 + il))
    out = []
    seen_blocks = set()

    def walk(ents, lo_key=None):
        for e in ents:
            if e["sub"] is not None:
                tc.assertIn(e["sub"], blocks, f"dangling subnode VCN in dir {recno}")
                seen_blocks.add(e["sub"])
                walk(blocks[e["sub"]][1])
            if e["key"] is not None:
                f = parse_fn(e["key"])
                tc.assertEqual(f["parent"] & 0xFFFFFFFFFFFF, recno, "index key parent ref")
                out.append((f["name"], e["ref"] & 0xFFFFFFFFFFFF))
    walk(root)
    tc.assertEqual(seen_blocks, set(blocks), f"unreferenced INDX blocks in dir {recno}")
    up = bs.upcase_table()
    keys = [tuple(up[c] for c in bs.name_units(n)) + (0,) for n, _ in out]
    tc.assertEqual(keys, sorted(keys), f"index order in dir {recno}")
    return out


# --------------------------------------------------------------------------- tests

class BuilderSelfCheck(unittest.TestCase):

    def check_files(self, scenario):
        img, truth = get(scenario)
        old = [v for v in truth["volumes"] if v["role"] == "old"]
        vols = {v["name"]: v for v in old}
        n_checked = 0
        for f in truth["files"]:
            vt = vols[f.get("volume", "old")]
            V = Image(img, vt["start"], vt["cluster_size"])
            if not f["record_survives"]:
                continue
            raw = img[f["record_offset"]:f["record_offset"] + 1024]
            r = parse_record(raw)
            self.assertEqual(r["recno"], f["recno"])
            self.assertEqual(r["seq"], f["seq"])
            self.assertEqual(r["flags"] & 3, 3 if f["is_dir"] else 1, f["path"])
            fns = [parse_fn(a.value) for a in r["attrs"] if a.type == 0x30]
            self.assertEqual(sorted((x["name"], x["ns"]) for x in fns),
                             sorted((x["name"], x["ns"]) for x in f["names"]))
            self.assertEqual(r["link"], len(fns))
            for x in fns:
                self.assertEqual(x["parent"], f["parent_recno"] | (f["parent_seq"] << 48))
            si = [a for a in r["attrs"] if a.type == 0x10][0].value
            self.assertEqual(list(struct.unpack_from("<QQQQ", si, 0)), f["si_filetimes"])
            self.assertEqual(bs.ft_iso(u64(si, 0)), f["si_ctime"])
            self.assertEqual(bs.ft_iso(u64(si, 8)), f["si_mtime"])
            self.assertEqual(bs.ft_iso(u64(si, 24)), f["si_atime"])
            if f["is_dir"]:
                continue
            exts = []
            for e in f.get("ext_records", []):
                er = parse_record(img[e["offset"]:e["offset"] + 1024])
                self.assertEqual(er["recno"], e["recno"])
                self.assertEqual(er["base"], f["recno"] | (f["seq"] << 48))
                exts.append(er)
                al = [a for a in r["attrs"] if a.type == 0x20]
                self.assertEqual(len(al), 1)
                v, o, refs = al[0].value, 0, []
                while o < len(v):
                    t, ln, nl, no, svcn, ref, aid = struct.unpack_from("<IHBBQQH", v, o)
                    refs.append((t, svcn, ref))
                    o += ln
                self.assertIn((0x80, e["first_vcn"], e["recno"] | (e["seq"] << 48)), refs)
            data, runs, res = data_of(V, r, exts)
            self.assertEqual(res, f["layout"] == "resident", f["path"])
            self.assertEqual(len(data), f["size"])
            self.assertEqual([[l, n] for l, n in runs], [[lcn, n] for _, lcn, n in f["runs"]], f["path"])
            if f["expect"] == "undetectable_damage":
                self.assertNotEqual(hashlib.sha256(data).hexdigest(), f["sha256"], f["path"])
            if f["expect"] in ("recovered", "recovered_orphan", "encrypted_raw"):
                self.assertEqual(hashlib.sha256(data).hexdigest(), f["sha256"], f["path"])
                # data_ranges hash too (holes / uninitialised tail aside)
                if f["layout"] in ("contiguous", "fragmented", "attrlist") and f["init_size"] == f["size"]:
                    blob = b"".join(img[a:b] for a, b in f["data_ranges"])
                    self.assertEqual(hashlib.sha256(blob).hexdigest(), f["sha256"], f["path"])
            for s in f.get("streams", []):
                a = [a for a in r["attrs"] if a.type == 0x80 and a.name == s["name"]][0]
                self.assertEqual(hashlib.sha256(a.value).hexdigest(), s["sha256"])
            n_checked += 1
        self.assertGreater(n_checked, 0)

    def check_mbr(self, scenario):
        img, truth = get(scenario)
        self.assertEqual(img[510:512], b"\x55\xaa")
        self.assertEqual(len(img), truth["image_size"])
        for p in truth["partitions"]:
            e = 0x1BE + 16 * p["index"]
            self.assertEqual(img[e + 4], 0x07)
            self.assertEqual(struct.unpack_from("<II", img, e + 8), (p["start_lba"], p["sectors"]))
            self.assertEqual(img[e] == 0x80, p["boot"])
        new = [v for v in truth["volumes"] if v["role"] == "new"] or truth["volumes"]
        self.assertEqual(sorted(p["start"] for p in truth["partitions"]), sorted(v["start"] for v in new))

    def new_bitmap(self, img, vt):
        V = Image(img, vt["start"], vt["cluster_size"])
        r0 = parse_record(img[V.off(vt["mft_lcn"]):V.off(vt["mft_lcn"]) + 1024])
        md = [a for a in r0["attrs"] if a.type == 0x80][0]
        r6 = parse_record(V.read_runs(md.runs, md.real)[6 * 1024:7 * 1024])
        bd = [a for a in r6["attrs"] if a.type == 0x80][0]
        return V, V.read_runs(bd.runs, bd.real)

    def test_windows_installed(self):
        img, truth = get("windows_installed")
        self.check_mbr("windows_installed")
        self.check_files("windows_installed")
        old = [v for v in truth["volumes"] if v["role"] == "old"][0]
        new = [v for v in truth["volumes"] if v["role"] == "new"][0]
        self.assertGreaterEqual(len(old["mft_extents"]), 3)
        self.assertGreater(len(truth["files"]), 1400)
        self.assertLessEqual(truth["image_size"], 160 * 1024 * 1024)
        recs, paths = walk_volume(self, img, new)
        self.assertGreater(len(recs), 256)
        self.assertIn("Windows/System32/kernel32.dll", paths.values())
        self.assertIn("pagefile.sys", paths.values())
        c = truth["expect_counts"]
        for k in ("recovered", "recovered_orphan", "record_lost", "overwritten", "undetectable_damage"):
            self.assertGreater(c.get(k, 0), 0, k)
        alloc = bs.RangeSet(truth["new_volume_allocated_ranges"])
        lost_elsewhere = 0
        for f in truth["files"]:
            if f["recno"] < new["mft_records"]:
                self.assertFalse(f["record_survives"], f["path"])
            else:  # beyond the new $MFT: lost only where new data landed on an old MFT fragment
                hit = alloc.overlap(f["record_offset"], f["record_offset"] + 1024) > 0
                self.assertEqual(f["record_survives"], not hit, f["path"])
                lost_elsewhere += hit
        self.assertGreater(lost_elsewhere, 0, "new data over an old $MFT fragment")
        # deleted new files: record present with in-use clear, clusters free in the new bitmap, bytes really there
        V, bm = self.new_bitmap(img, new)
        deleted = [r for i, r in recs.items() if not r["flags"] & 1 and any(a.type == 0x30 for a in r["attrs"])]
        self.assertGreaterEqual(len(deleted), 5)
        for a, b in truth["new_deleted_ranges"]:
            for cl in range((a - new["start"]) // V.cs, (b - new["start"]) // V.cs):
                self.assertFalse((bm[cl >> 3] >> (cl & 7)) & 1)
        for r in deleted:
            d = [a for a in r["attrs"] if a.type == 0x80][0]
            fn = parse_fn([a for a in r["attrs"] if a.type == 0x30][0].value)
            self.assertTrue(fn["name"].endswith(".tmp"))
            self.assertTrue(d.nonres and all(l is not None for l, _ in d.runs))
        dr = bs.RangeSet(truth["new_deleted_ranges"])
        und = [f for f in truth["files"] if f["expect"] == "undetectable_damage"]
        for f in und:
            self.assertEqual(sum(alloc.overlap(a, b) for a, b in f["data_ranges"]), 0)
            self.assertGreater(sum(dr.overlap(a, b) for a, b in f["data_ranges"]), 0)
        # (recno, seq) collisions: new records sitting at old directory numbers with the same sequence number
        self.assertTrue(truth["new_generation_index_collisions"])
        olddirs = {f["recno"]: f for f in truth["files"] if f["is_dir"]}
        n_indx = 0
        for col in truth["new_generation_index_collisions"]:
            o = olddirs[col["recno"]]
            self.assertEqual((o["seq"], o["path"]), (col["seq"], col["old_path"]))
            self.assertFalse(o["record_survives"])
            self.assertEqual(recs[col["recno"]]["seq"], col["seq"])
            self.assertEqual(paths[col["recno"]], col["new_path"])
            n_indx += col["new_entry_in"].startswith("INDX@")
        self.assertGreater(n_indx, 0)
        self.assertTrue(any(f.get("placeholder") and f["recno"] in {c["recno"] for c in
                            truth["new_generation_index_collisions"]} for f in truth["files"]),
                        "some colliding old dir is a placeholder that must be named from OLD INDX only")
        self.check_alloc_ranges(img, truth)

    def test_compressed_efs(self):
        img, truth = get("compressed_efs")
        self.check_mbr("compressed_efs")
        self.check_files("compressed_efs")
        vt = truth["volumes"][0]
        recs, paths = walk_volume(self, img, vt)
        self.assertEqual({i: p for i, p in paths.items() if i >= 64}, {f["recno"]: f["path"] for f in truth["files"]})
        comp = [f for f in truth["files"] if f["layout"] == "compressed"]
        self.assertGreaterEqual(len(comp), 5)
        kinds = {k for f in comp for k in f["compression"]["units"]}
        self.assertEqual(kinds, {"comp", "raw", "sparse"})
        V = Image(img, vt["start"], vt["cluster_size"])
        saw_stored_chunk = False
        for f in comp:
            r = parse_record(img[f["record_offset"]:f["record_offset"] + 1024])
            d = [a for a in r["attrs"] if a.type == 0x80][0]
            self.assertEqual((d.flags & 1, d.cu), (1, 4))
            self.assertEqual(d.alloc % (16 * V.cs), 0)
            self.assertTrue(u32(r["attrs"][0].value, 32) & 0x800, "SI FILE_ATTRIBUTE_COMPRESSED")
            self.assertEqual(f["sha256"], hashlib.sha256(decompress_runs(V, d.runs, d.real)).hexdigest())
            vm = []
            for lcn, n in d.runs:
                vm += [None] * n if lcn is None else list(range(lcn, lcn + n))
            for u, kind in enumerate(f["compression"]["units"]):
                cl = vm[16 * u:16 * u + 16]
                real = [c for c in cl if c is not None]
                self.assertEqual(kind, "sparse" if not real else ("raw" if len(real) == 16 else "comp"))
                if kind == "comp":
                    h = u16(img, V.off(real[0]))
                    self.assertEqual((h >> 12) & 7, 3)
                    raw = b"".join(img[V.off(c):V.off(c + 1)] for c in real)
                    o = 0
                    while o + 2 <= len(raw) and u16(raw, o):
                        hh = u16(raw, o)
                        saw_stored_chunk |= not hh & 0x8000
                        o += 2 + (hh & 0xFFF) + 1
        self.assertTrue(saw_stored_chunk, "a stored (uncompressed) chunk inside a compressed unit")
        frag = [f for f in comp if len([r for r in f["runs"] if r[1] is not None]) > 2]
        self.assertTrue(frag)
        efs = [f for f in truth["files"] if f.get("encrypted")]
        self.assertEqual([f["expect"] for f in efs], ["encrypted_raw"])
        r = parse_record(img[efs[0]["record_offset"]:efs[0]["record_offset"] + 1024])
        d = [a for a in r["attrs"] if a.type == 0x80][0]
        self.assertTrue(d.flags & 0x4000)
        self.assertTrue(any(a.type == 0x100 and a.name == "$EFS" for a in r["attrs"]))
        self.assertEqual(hashlib.sha256(V.read_runs(d.runs, d.real)).hexdigest(), efs[0]["sha256"])

    def test_lznt1_roundtrip(self):
        import random
        rnd = random.Random(5)
        samples = [b"", b"a", b"abc" * 5000, bytes(65536), rnd.randbytes(65536), rnd.randbytes(5000),
                   bs.text_bytes(rnd, 65536), bs.text_bytes(rnd, 30000) + rnd.randbytes(4096) + bytes(9000),
                   bytes(range(256)) * 40]
        for data in samples:
            enc = bs.lznt1_compress(data)
            self.assertEqual(lznt1_decompress(enc, len(data)), data)
        self.assertLess(len(bs.lznt1_compress(bs.text_bytes(rnd, 65536))), 40000)

    # ---- per scenario
    def test_plain(self):
        img, truth = get("plain")
        self.check_mbr("plain")
        self.check_files("plain")
        vt = truth["volumes"][0]
        recs, paths = walk_volume(self, img, vt)
        want = {f["recno"]: f["path"] for f in truth["files"]}
        got = {i: p for i, p in paths.items() if i >= 64}
        self.assertEqual(got, want)
        self.assertEqual(set(truth["expect_counts"]), {"recovered"})
        self.assertTrue(all(f["data_status"] == "ok" for f in truth["files"]))
        self.common_name_checks(truth)
        big = [f for f in truth["files"] if f["is_dir"] and len(f["indx_blocks"]) >= 2]
        self.assertTrue(big, "some directory with several INDX blocks")
        self.assertTrue(any(f["layout"] == "attrlist" for f in truth["files"]))

    def test_fragmented_and_sparse(self):
        img, truth = get("fragmented_and_sparse")
        self.check_mbr("fragmented_and_sparse")
        self.check_files("fragmented_and_sparse")
        vt = truth["volumes"][0]
        self.assertEqual(vt["cluster_size"], 512)
        self.assertGreaterEqual(len(vt["mft_extents"]), 2)
        recs, paths = walk_volume(self, img, vt)
        want = {f["recno"]: f["path"] for f in truth["files"]}
        self.assertEqual({i: p for i, p in paths.items() if i >= 64}, want)
        self.common_name_checks(truth)
        by = {f["path"].rsplit("/", 1)[-1]: f for f in truth["files"]}
        fr = by["çok_parçalı_video.mp4"]
        lcns = [r[1] for r in fr["runs"]]
        self.assertGreaterEqual(len(lcns), 5)
        self.assertNotEqual(lcns, sorted(lcns), "runs out of disk order")
        self.assertTrue(any(r[1] is None for r in by["sanal_disk.vhd"]["runs"]))
        self.assertIsNone(by["seyrek_başlangıç.dat"]["runs"][0][1])
        self.assertLess(by["yarım_yazılmış.log"]["init_size"], by["yarım_yazılmış.log"]["size"])
        self.assertEqual(by["boş dosya.txt"]["size"], 0)
        self.assertEqual(by["not.txt"]["layout"], "resident")
        self.assertEqual(by["parçalı_büyük_arşiv.zip"]["layout"], "attrlist")
        self.assertEqual(by["indirilen_belge.pdf"]["streams"][0]["name"], "Zone.Identifier")
        self.assertEqual(sorted(f["names"][0]["ns"] for f in truth["files"] if f["path"].endswith("otlar.txt")),
                         [0, 0])
        # runlist encodings: delta -128 is one byte 0x80, LCN 40000 needs three bytes
        f = by["küçük parçalı.bin"]
        r = img[f["record_offset"]:f["record_offset"] + 1024]
        self.assertIn(bytes([0x11, 3, 0x80]), unfixup(r))
        f = by["uzak_başlangıç.dat"]
        self.assertIn(bytes([0x31, 20, 0x40, 0x9C, 0x00]), unfixup(img[f["record_offset"]:f["record_offset"] + 1024]))
        # sparse attribute: flag 0x8000, header 0x48 with compressed size
        f = by["sanal_disk.vhd"]
        rr = parse_record(img[f["record_offset"]:f["record_offset"] + 1024])
        d = [a for a in rr["attrs"] if a.type == 0x80][0]
        self.assertTrue(d.flags & 0x8000)
        # INDX VCNs with 512-byte clusters are multiples of 8
        multi = [x for x in truth["files"] if x["is_dir"] and len(x["indx_blocks"]) >= 2]
        self.assertTrue(multi)
        self.assertTrue(all(b["vcn"] % 8 == 0 for x in multi for b in x["indx_blocks"]))

    def test_quickformat_same_offset(self):
        img, truth = get("quickformat_same_offset")
        self.check_mbr("quickformat_same_offset")
        self.check_files("quickformat_same_offset")
        old = [v for v in truth["volumes"] if v["role"] == "old"][0]
        new = [v for v in truth["volumes"] if v["role"] == "new"][0]
        self.assertEqual((old["start"], old["cluster_size"], old["mft_lcn"]), (new["start"], new["cluster_size"],
                                                                                new["mft_lcn"]))
        self.assertNotEqual(old["serial"], new["serial"])
        self.assertGreaterEqual(len(old["mft_extents"]), 2)
        self.assertFalse(old["record0_survives"])
        recs, paths = walk_volume(self, img, new)  # the new volume is a complete, valid NTFS
        self.assertEqual(len(recs), 256)
        self.assertFalse([p for i, p in paths.items() if i >= 16 and not p.startswith("$Extend")],
                         "new volume has no user files")
        self.assertGreater(max(f["recno"] for f in truth["files"]), 600)
        c = truth["expect_counts"]
        for k in ("recovered", "record_lost", "recovered_orphan", "overwritten", "partial"):
            self.assertGreater(c.get(k, 0), 0, k)
        for f in truth["files"]:
            self.assertEqual(f["record_survives"], f["recno"] >= 256, f["path"])
        self.assertTrue(any(f.get("placeholder") for f in truth["files"]))
        big = [f for f in truth["files"] if f["is_dir"] and f["children"] >= 250]
        self.assertTrue(big and len(big[0]["indx_blocks"]) >= 3)
        self.check_alloc_ranges(img, truth)

    def test_repartitioned_shift(self):
        img, truth = get("repartitioned_shift")
        self.check_mbr("repartitioned_shift")
        self.check_files("repartitioned_shift")
        old = [v for v in truth["volumes"] if v["role"] == "old"][0]
        self.assertEqual(old["start"], 63 * 512)
        self.assertFalse(old["primary_boot_survives"])
        self.assertTrue(old["backup_boot_survives"])
        self.assertTrue(old["record0_survives"])
        bk = parse_boot(img[old["backup_boot_offset"]:old["backup_boot_offset"] + 512])
        self.assertEqual((bk["hidden"], bk["cs"], bk["mft"]), (63, old["cluster_size"], old["mft_lcn"]))
        r0 = parse_record(img[old["mft_extents_bytes"][0][0]:old["mft_extents_bytes"][0][0] + 1024])
        self.assertEqual(r0["recno"], 0)
        self.assertEqual([[l, n] for l, n in [a for a in r0["attrs"] if a.type == 0x80][0].runs],
                         old["mft_extents"])
        for v in truth["volumes"]:
            if v["role"] == "new":
                walk_volume(self, img, v)
        c = truth["expect_counts"]
        self.assertGreater(c["recovered"], sum(c.values()) / 2)
        for k in ("record_lost", "overwritten", "partial"):
            self.assertGreater(c.get(k, 0), 0, k)
        self.check_alloc_ranges(img, truth)

    def check_alloc_ranges(self, img, truth):
        rs = bs.RangeSet(truth["overwritten_ranges"])
        for a, b in truth["new_volume_allocated_ranges"]:
            self.assertEqual(rs.overlap(a, b), b - a, "allocated range not actually written")

    def common_name_checks(self, truth):
        names = [n for f in truth["files"] for n in f["names"]]
        self.assertTrue(any(len(n["name"].encode("utf-8")) > 255 for n in names), "long UTF-8 name")
        self.assertTrue(all(len(n["name"].encode("utf-16-le")) // 2 <= 255 for n in names))
        self.assertTrue(any(n["ns"] == 3 for n in names))
        self.assertTrue(any(n["ns"] == 2 for n in names))
        self.assertTrue(any(set(n["name"]) & set("çğıİöşüÇĞÖŞÜ") for n in names))
        for f in truth["files"]:
            for k in ("si_ctime", "si_mtime", "si_atime"):
                self.assertTrue("2010" <= f[k][:4] <= "2015", f[k])

    def test_deterministic_and_written(self):
        d1, t1 = bs.build_disk("plain", 7)
        d2, t2 = bs.build_disk("plain", 7)
        self.assertEqual(hashlib.sha256(d1.buf).digest(), hashlib.sha256(d2.buf).digest())
        self.assertEqual(json.dumps(t1), json.dumps(t2))
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "x.img")
            t = bs.build("fragmented_and_sparse", p, 3)
            self.assertEqual(os.path.getsize(p), t["image_size"])

    def test_runlist_codec(self):
        runs = [(20000, 37), (20200, 20), (20100, 50), (None, 5000), (20328, 16), (20060, 300), (40000, 1)]
        enc = bs.encode_runlist(runs)
        self.assertEqual(runlist(enc, 0, len(enc)), runs)
        self.assertEqual(bs.encode_runlist([(0, 2)]), bytes([0x11, 2, 0, 0]))
        self.assertEqual(bs.encode_runlist([(100, 1), (228, 1)]), bytes([0x11, 1, 100, 0x21, 1, 128, 0, 0]))


if __name__ == "__main__":
    unittest.main()
