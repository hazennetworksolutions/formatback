"""Find volumes and their geometry, separate record generations, compute the new volume's
allocated byte ranges (used to flag overwritten old files)."""
from __future__ import annotations

import bisect
import json
import os
import re
import sys
from collections import Counter, defaultdict

from . import ntfs, rawio
from .i18n import L
from .scan import meta_get, open_case

CLUSTER_SIZES = [512 << i for i in range(8)]  # 512 .. 64 KiB

# Confidence of an old-volume fragment's geometry; lower wins when two fragments hold the same recno.
GEOM_RANK = {"boot+mft0": 0, "mft0": 0, "boot": 1, "indx": 2, "carved": 2, "indx-weak": 3, "range": 4, "sole": 4}
UNCONFIRMED_SOURCES = ("range", "sole")


class Image:
    def __init__(self, path: str):
        self.path = path
        self.fd = rawio.open_ro(path)
        self.size = rawio.size_of(self.fd)

    def read(self, off: int, n: int) -> bytes:
        if off < 0 or off >= self.size or n <= 0:
            return b""
        return rawio.pread(self.fd, min(n, self.size - off), off)

    def close(self):
        os.close(self.fd)


# --------------------------------------------------------------------------- ranges

class Ranges:
    """Sorted, merged, half-open byte ranges with overlap queries."""

    def __init__(self, ranges=()):
        rs = sorted((int(a), int(b)) for a, b in ranges if b > a)
        merged: list[list[int]] = []
        for a, b in rs:
            if merged and a <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], b)
            else:
                merged.append([a, b])
        self.starts = [a for a, _ in merged]
        self.ends = [b for _, b in merged]

    def __len__(self):
        return len(self.starts)

    def overlap(self, a: int, b: int) -> int:
        """Number of bytes of [a, b) covered."""
        if not self.starts or b <= a:
            return 0
        i = max(bisect.bisect_right(self.starts, a) - 1, 0)
        tot = 0
        while i < len(self.starts) and self.starts[i] < b:
            lo, hi = max(a, self.starts[i]), min(b, self.ends[i])
            if hi > lo:
                tot += hi - lo
            i += 1
        return tot

    def contains(self, x: int) -> bool:
        i = bisect.bisect_right(self.starts, x) - 1
        return i >= 0 and x < self.ends[i]

    def subtract(self, other: "Ranges") -> "Ranges":
        """self minus other."""
        out = []
        j = 0
        for a, b in zip(self.starts, self.ends):
            cur = a
            while j < len(other.starts) and other.ends[j] <= cur:
                j += 1
            k = j
            while k < len(other.starts) and other.starts[k] < b:
                if other.starts[k] > cur:
                    out.append((cur, other.starts[k]))
                cur = max(cur, other.ends[k])
                if cur >= b:
                    break
                k += 1
            if cur < b:
                out.append((cur, b))
        return Ranges(out)

    def to_list(self):
        return [[a, b] for a, b in zip(self.starts, self.ends)]

    def total(self) -> int:
        return sum(b - a for a, b in zip(self.starts, self.ends))


def bitmap_to_ranges(bitmap: bytes, start: int, cs: int, nclusters: int | None = None) -> list[tuple[int, int]]:
    """Cluster bitmap -> byte ranges of allocated clusters."""
    out: list[tuple[int, int]] = []
    limit = len(bitmap) * 8 if nclusters is None else min(nclusters, len(bitmap) * 8)
    for m in re.finditer(rb"[^\x00]+", bitmap):
        i0, i1 = m.start(), m.end()
        run_start = None
        bit = i0 * 8
        for byte in bitmap[i0:i1]:
            if byte == 0xFF:
                if run_start is None:
                    run_start = bit
                bit += 8
                continue
            for k in range(8):
                if byte & (1 << k):
                    if run_start is None:
                        run_start = bit + k
                elif run_start is not None:
                    out.append((run_start, bit + k))
                    run_start = None
            bit += 8
        if run_start is not None:
            out.append((run_start, bit))
    return [(start + a * cs, start + min(b, limit) * cs) for a, b in out if a < limit]


# --------------------------------------------------------------------------- helpers

def image_map_path(image: str) -> str | None:
    """disk.img -> disk.map (ddrescue / FormatBack imager mapfile next to the image), if present."""
    p = os.path.splitext(image)[0] + ".map"
    return p if os.path.isfile(p) else None


def unread_ranges_from_map(path: str, image_size: int) -> list[tuple[int, int]]:
    """Every area the imager did NOT read successfully (status other than '+'). Those bytes are zeros in the
    image, not data. Raises ValueError on a damaged mapfile (we never guess)."""
    out = []
    first = True
    with open(path, encoding="ascii", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if first:               # current_pos / current_status line
                first = False
                continue
            pos, size, st = int(parts[0], 0), int(parts[1], 0), parts[2]
            if st != "+":
                out.append((pos, min(pos + size, image_size)))
    if first:
        raise ValueError(L("mapfile is empty", "mapfile boş"))
    return out


def mft_record_offset(mft_runs: list[ntfs.Run], recno: int, rs: int, cs: int, vstart: int) -> int | None:
    byte = recno * rs
    lcn = ntfs.runs_lookup(mft_runs, byte // cs)
    if lcn is None:
        return None
    return vstart + lcn * cs + byte % cs


def read_nonresident(img: Image, attr: ntfs.Attribute, vstart: int, cs: int, limit: int | None = None) -> bytes:
    size = attr.real_size if limit is None else min(attr.real_size, limit)
    out = bytearray()
    for r in attr.runs:
        if len(out) >= size:
            break
        n = min(r.length * cs, size - len(out))
        out += b"\0" * n if r.lcn is None else img.read(vstart + r.lcn * cs, n).ljust(n, b"\0")
    return bytes(out[:size])


def data_runs_of(rec: ntfs.MftRecord, name: str = "") -> list[ntfs.Run]:
    runs: list[ntfs.Run] = []
    for a in sorted(rec.find(ntfs.ATTR_DATA, name), key=lambda a: a.start_vcn):
        if not a.resident:
            runs.extend(a.runs)
    return runs


def load_record(db, off: int) -> ntfs.MftRecord | None:
    row = db.execute("SELECT raw FROM records WHERE off=?", (off,)).fetchone()
    return ntfs.parse_mft_record(row[0], off) if row else None


def detect_partitions(img: Image) -> tuple[list[ntfs.Partition], int]:
    """Parse the partition table with 512- and 4096-byte logical sectors (USB bridges with 4K emulation
    store MBR/GPT LBAs in 4 KiB units) and keep the reading whose partitions start with NTFS boot sectors."""
    best = None
    for sec in (512, 4096):
        try:
            parts = ntfs.parse_partitions(img.read, sec)
        except Exception:  # noqa: BLE001 - a garbage table must not abort the analysis
            parts = []
        score = sum(1 for p in parts if ntfs.parse_boot(img.read(p.start, 512), p.start))
        if best is None or score > best[0]:
            best = (score, sec, parts)
    return best[2], best[1]


def new_mft_layout(db, img: Image, rec0: ntfs.MftRecord, S: int, C: int, RS: int) -> tuple[list[ntfs.Run], int]:
    """Runlist and initialized size of a current volume's $MFT, including $DATA extents kept in extension
    records via $ATTRIBUTE_LIST."""
    attrs = [a for a in rec0.find(ntfs.ATTR_DATA, "") if not a.resident]
    entries = ntfs.attribute_list(rec0, lambda a: read_nonresident(img, a, S, C, limit=1 << 20))
    if entries:
        seen = {rec0.recno}
        for _ in range(4):   # extension records may sit in extents described by other extensions
            runs = sorted((r for a in attrs for r in a.runs), key=lambda r: r.vcn)
            added = False
            for e in entries:
                if e.type != ntfs.ATTR_DATA or e.name or e.recno in seen:
                    continue
                off = mft_record_offset(runs, e.recno, RS, C, S)
                if off is None:
                    continue
                rec = load_record(db, off) or ntfs.parse_mft_record(img.read(off, RS), off)
                if rec is None or rec.recno != e.recno or rec.seq != e.seq:
                    continue
                seen.add(e.recno)
                attrs.extend(a for a in rec.find(ntfs.ATTR_DATA, "") if not a.resident)
                added = True
            if not added:
                break
    attrs.sort(key=lambda a: a.start_vcn)
    runs = [r for a in attrs for r in a.runs]
    head = next((a for a in attrs if a.start_vcn == 0), None)
    init = min(head.init_size, head.real_size) if head else 0
    if init <= 0:   # sizes unreadable: fall back to the whole runlist rather than calling every record old
        init = sum(r.length for r in runs) * C
    return runs, init


def classify_new_generation(rows, runs: list[ntfs.Run], init: int, S: int, C: int, RS: int,
                            mirr: int | None = None) -> tuple[list[int], int]:
    """rows: [(off, recno)]. A record is NEW only if it sits exactly where the new $MFT keeps its record
    number, inside the initialized part (recno*RS < init), or in the first 4 slots of the new $MFTMirr.
    Old records survive in the allocated-but-never-initialized tail of the new $MFT and wherever the record
    number does not match the position. Returns (new offsets, number of old records inside new extents)."""
    ext = sorted((S + r.lcn * C, S + (r.lcn + r.length) * C, r.vcn * C) for r in runs if r.lcn is not None)
    ext_starts = [e[0] for e in ext]
    stale = 0
    new_offs = []
    for off, recno in rows:
        if recno is None or recno == 0xFFFFFFFF:
            continue
        if mirr is not None and mirr <= off < mirr + 4 * RS:
            if recno == (off - mirr) // RS:
                new_offs.append(off)
            continue
        i = bisect.bisect_right(ext_starts, off) - 1
        if i < 0 or off >= ext[i][1]:
            continue
        a, _, vbyte = ext[i]
        if recno * RS == vbyte + (off - a) and recno * RS < init:
            new_offs.append(off)
        else:
            stale += 1
    return new_offs, stale


def rank_fragments(keys, frag_geom: dict, frags: dict) -> list:
    """Order in which fragments claim record numbers: best geometry evidence first, then size."""
    return sorted(keys, key=lambda k: (GEOM_RANK.get(frag_geom[k][2], 9), -len(frags[k]), k))


# --------------------------------------------------------------------------- analysis

def analyze(case_dir: str, verbose: bool = True) -> dict:
    db = open_case(case_dir)
    img = Image(meta_get(db, "image"))
    log = (lambda *a: print(*a, file=sys.stderr)) if verbose else (lambda *a: None)
    unverified: list[str] = []      # reasons why the overwrite map of the new file system is not trustworthy

    mpath = image_map_path(img.path)
    unread = Ranges()
    image_map = L("none", "yok")
    if mpath:
        try:
            unread = Ranges(unread_ranges_from_map(mpath, img.size))
            image_map = mpath
            if unread.total():
                n = unread.total()
                log(L(f"WARNING: the image has unread areas: {n:,} bytes (files there count as INCOMPLETE)",
                      f"UYARI: imajda okunamamış alan var: {n:,} bayt (buradaki dosyalar EKSİK sayılır)"))
        except (OSError, ValueError) as e:
            unverified.append(L(f"could not read the image mapfile ({e})", f"imaj mapfile okunamadı ({e})"))
            image_map = L(f"unreadable: {e}", f"okunamadı: {e}")

    parts, sector = detect_partitions(img)
    log(L(f"Partitions: {len(parts)} (logical sector {sector})", f"Bölümler: {len(parts)} (mantıksal sektör {sector})"))
    for p in parts:
        log(L(f"  #{p.index} {p.scheme} type={p.type} start={p.start} size={p.size}",
              f"  #{p.index} {p.scheme} tip={p.type} başlangıç={p.start} boyut={p.size}"))

    boots = []
    for off, raw in db.execute("SELECT off, raw FROM boots ORDER BY off"):
        b = ntfs.parse_boot(raw, off)
        if b:
            boots.append(b)

    # ---- current volumes: boot sector at a partition start (or at 0 for a bare volume image)
    starts = [p.start for p in parts]
    if not starts:
        # No partition table (partition image, or table destroyed): every *primary* boot sector whose
        # $MFT record 0 is where it says counts as a current volume.
        starts = [0]
        for b in boots:
            r0 = load_record(db, b.offset + b.mft_lcn * b.cluster_size)
            if b.offset and r0 and r0.recno == 0 and any(f.name == "$MFT" for f in r0.file_names()):
                starts.append(b.offset)
        log(L(f"WARNING: no partition table; current volume candidates: {starts}",
              f"UYARI: bölüm tablosu yok; mevcut birim adayları: {starts}"))
    volumes: list[dict] = []
    boot_by_off = {b.offset: b for b in boots}
    for s in starts:
        b = boot_by_off.get(s) or ntfs.parse_boot(img.read(s, 512), s)
        if not b:
            p = next((p for p in parts if p.start == s), None)
            if p is not None and (p.type in ("0x07", "0x17", "0x27") or p.type == ntfs.GPT_BASIC_DATA):
                unverified.append(L(f"partition #{p.index} (start {s}) is NTFS type but its boot sector could not be read",
                                     f"bölüm #{p.index} (başlangıç {s}) NTFS tipinde ama boot sector okunamadı"))
            continue
        volumes.append(dict(id=len(volumes), role="current", start=s, cluster_size=b.cluster_size,
                            bytes_per_sector=b.bytes_per_sector,
                            record_size=b.record_size, index_size=b.index_size, size=b.volume_size(),
                            serial=f"{b.serial:016X}", mft_lcn=b.mft_lcn, mftmirr_lcn=b.mftmirr_lcn,
                            geometry_source="boot"))
    if not volumes:
        unverified.append(L("no current (new) NTFS volume found", "mevcut (yeni) NTFS birimi bulunamadı"))
    current_boot_offs = set()
    for v in volumes:
        current_boot_offs |= {v["start"], v["start"] + v["size"] - v["bytes_per_sector"]}

    rec_vol: dict[int, int] = {}       # record offset -> volume id
    rec_src: dict[int, str] = {}       # record offset -> geometry source
    allocated: list[tuple[int, int]] = []
    new_ever: list[tuple[int, int]] = []
    rows = db.execute("SELECT off, recno FROM records").fetchall()
    for v in volumes:
        S, C, RS = v["start"], v["cluster_size"], v["record_size"]
        vend = S + v["size"]
        v["overwrite_map"] = "ok"
        allocated.append((S, S + C))                                              # boot cluster
        allocated.append((vend - v["bytes_per_sector"], vend))                    # backup boot sector
        mft0_off = S + v["mft_lcn"] * C
        rec0 = load_record(db, mft0_off) or ntfs.parse_mft_record(img.read(mft0_off, RS), mft0_off)
        if not rec0 or rec0.recno not in (0, None):
            log(L(f"  WARNING!!! could not read the new $MFT record of volume {v['id']}: overwrites CANNOT be detected",
                  f"  UYARI!!! birim {v['id']} için yeni $MFT kaydı okunamadı: üzerine yazılma tespiti YAPILAMAZ"))
            unverified.append(L(f"volume {v['id']}: could not read new $MFT record 0",
                                f"birim {v['id']}: yeni $MFT kaydı 0 okunamadı"))
            v["mft_extents"] = []
            v["overwrite_map"] = "unverified"
            continue
        runs, init = new_mft_layout(db, img, rec0, S, C, RS)
        v["mft_init_size"] = init
        v["mft_extents"] = [[S + r.lcn * C, S + (r.lcn + r.length) * C] for r in runs if r.lcn is not None]
        # A record belongs to the new generation only if it sits exactly where the new $MFT puts its
        # record number, inside the initialized part. Old records survive in the allocated-but-never-
        # initialized tail of the new $MFT and anywhere the record number does not match the position.
        mirr = S + v["mftmirr_lcn"] * C
        new_offs, stale_in_mft = classify_new_generation(rows, runs, init, S, C, RS, mirr)
        for off in new_offs:
            rec_vol[off] = v["id"]
            rec_src[off] = "new"
        if stale_in_mft:
            log(L(f"  volume {v['id']}: {stale_in_mft} old records inside the new $MFT area "
                  f"(uninitialized tail / position mismatch)",
                  f"  birim {v['id']}: yeni $MFT alanında {stale_in_mft} eski kayıt (başlatılmamış kuyruk / konum uyuşmaz)"))
        # every cluster any new-generation record ever pointed at (in use or deleted, base or extension,
        # $LogFile, $UsnJrnl ...): written by the new system at some point, maybe freed again since
        for off in new_offs:
            rec = load_record(db, off)
            if rec is None:
                continue
            for a in rec.attrs:
                if a.resident or sum(r.length for r in a.runs if r.lcn is not None) * C > v["size"]:
                    continue    # resident, or a corrupt runlist larger than the volume: ignore
                for r in a.runs:
                    if r.lcn is None:
                        continue
                    lo, hi = S + r.lcn * C, S + (r.lcn + r.length) * C
                    if lo < vend:
                        new_ever.append((lo, min(hi, vend)))
        # $Bitmap (record 6) -> clusters claimed by this (new) file system
        bm_off = mft_record_offset(runs, 6, RS, C, S)
        bm = load_record(db, bm_off) if bm_off is not None else None
        if bm is None and bm_off is not None:
            bm = ntfs.parse_mft_record(img.read(bm_off, RS), bm_off)
        data = [a for a in bm.find(ntfs.ATTR_DATA, "")] if bm and bm.recno in (6, None) else []
        need = (v["size"] // C + 7) // 8
        bits = b""
        if data:
            a = data[0]
            bits = a.value if a.resident else read_nonresident(img, a, S, C, limit=need + 8)
        if len(bits) < need:
            log(L(f"  WARNING!!! volume {v['id']}: new $Bitmap unreadable/incomplete ({len(bits)}/{need} bytes): "
                  f"overwrites CANNOT be detected",
                  f"  UYARI!!! birim {v['id']}: yeni $Bitmap okunamadı/eksik ({len(bits)}/{need} bayt): "
                  f"üzerine yazılma tespiti YAPILAMAZ"))
            unverified.append(L(f"volume {v['id']}: could not read the new $Bitmap ({len(bits)}/{need} bytes)",
                                f"birim {v['id']}: yeni $Bitmap okunamadı ({len(bits)}/{need} bayt)"))
            v["overwrite_map"] = "unverified"
        meta_ext = list(map(tuple, v["mft_extents"]))
        if data and not data[0].resident:
            meta_ext += [(S + r.lcn * C, S + (r.lcn + r.length) * C) for r in data[0].runs if r.lcn is not None]
        if any(unread.overlap(a, b) for a, b in meta_ext):
            log(L(f"  WARNING!!! volume {v['id']}: the new $MFT/$Bitmap lies on unreadable sectors: "
                  f"overwrite detection is NOT RELIABLE",
                  f"  UYARI!!! birim {v['id']}: yeni $MFT/$Bitmap okunamayan sektörlere denk geliyor: "
                  f"üzerine yazılma tespiti GÜVENİLMEZ"))
            unverified.append(L(f"volume {v['id']}: new $MFT/$Bitmap on unreadable sectors",
                                f"birim {v['id']}: yeni $MFT/$Bitmap okunamayan sektörlerde"))
            v["overwrite_map"] = "unverified"
        rngs = bitmap_to_ranges(bits, S, C, v["size"] // C)
        allocated.extend(rngs)
        v["allocated_bytes"] = sum(b - a for a, b in rngs)
        allocated.extend(map(tuple, v["mft_extents"]))
        v["records"] = len(new_offs)
        used = v.get('allocated_bytes', 0) / 1e9
        log(L(f"Current (new) volume {v['id']}: start={S} cluster={C} MFT records={v['records']} used={used:.2f} GB",
              f"Mevcut (yeni) birim {v['id']}: başlangıç={S} küme={C} MFT kayıt={v['records']} dolu={used:.2f} GB"))
    # The current partition table itself, and every partition in it that is not one of the parsed NTFS
    # volumes (EFI/FAT32, MSR, other): written by the new system, contents unknown -> SUSPECT for old data.
    if parts:
        allocated.append((0, sector))
        if any(p.scheme == "gpt" for p in parts):
            gl = max(34 * 512, 6 * sector)
            allocated.append((sector, sector + gl))
            allocated.append((max(img.size - gl, 0), img.size))
    vstarts = {v["start"] for v in volumes}
    for p in parts:
        if p.start in vstarts or p.type.lower() in ("0x05", "0x0f", "0x85") or p.size <= 0:
            continue
        new_ever.append((p.start, min(p.start + p.size, img.size)))
        log(L(f"  partition #{p.index} (type {p.type}) is not NTFS: old data inside it will count as SUSPECT",
              f"  bölüm #{p.index} (tip {p.type}) NTFS değil: içindeki eski veri ŞÜPHELİ sayılacak"))
    alloc = Ranges(allocated)
    suspect = Ranges(new_ever).subtract(alloc)
    if suspect.total():
        mb = suspect.total() / 1e6
        log(L(f"Space the new system wrote and then freed: {mb:.1f} MB (old files there are SUSPECT)",
              f"Yeni sistemin yazıp sonra boşalttığı alan: {mb:.1f} MB (buradaki eski dosyalar ŞÜPHELİ)"))
    for r in unverified:
        log(L("WARNING!!! ", "UYARI!!! ") + r)

    # ---- fragments of the remaining records
    frags: dict[int, list[tuple[int, int]]] = defaultdict(list)    # key -> [(off, recno)]
    rsizes = Counter()
    for off, size, recno in db.execute("SELECT off, size, recno FROM records"):
        if off in rec_vol or recno is None or recno == 0xFFFFFFFF:
            continue
        frags[off - recno * size].append((off, recno))
        rsizes[size] += 1
    n = sum(len(v) for v in frags.values())
    log(L(f"Old record candidates: {n} records, {len(frags)} MFT fragments",
          f"Eski kayıt adayları: {n} kayıt, {len(frags)} MFT parçası"))

    # ---- INDX owners (blocks in space the new system wrote are new-generation: they do not vote)
    owners: dict[int, list[tuple[int, int, int, int]]] = defaultdict(list)   # recno -> [(seq, vcn, off, size)]
    idx_sizes = Counter()
    for off, size, raw in db.execute("SELECT off, size, raw FROM indx"):
        if alloc.contains(off) or suspect.contains(off):
            continue
        blk = ntfs.parse_indx(raw, off, include_slack=False)
        if not blk:
            continue
        o = blk.owner()
        if o:
            owners[o[0]].append((o[1], blk.vcn, off, blk.size))
            idx_sizes[blk.size] += 1

    # ---- votes per fragment
    frag_votes: dict[int, Counter] = defaultdict(Counter)
    frag_pairs: Counter = Counter()
    mft0_records: list[ntfs.MftRecord] = []
    for off, size, recno, raw in db.execute("SELECT off, size, recno, raw FROM records"):
        if off in rec_vol or recno is None or recno == 0xFFFFFFFF:
            continue
        key = off - recno * size
        flags = ntfs.u16(raw, 0x16)[0]
        if recno == 0:
            rec = ntfs.parse_mft_record(raw, off)
            if rec and any(fn.name == "$MFT" for fn in rec.file_names()):
                mft0_records.append(rec)
            continue
        if not flags & ntfs.REC_DIRECTORY or recno not in owners:
            continue
        rec = ntfs.parse_mft_record(raw, off)
        if rec:
            ia = [a for a in rec.find(ntfs.ATTR_INDEX_ALLOCATION, "$I30") if not a.resident]
            runs = [r for a in sorted(ia, key=lambda a: a.start_vcn) for r in a.runs]
            if not runs:
                continue
            for seq, vcn, ioff, isize in owners[recno]:
                if seq and rec.seq and seq != rec.seq:
                    continue
                frag_pairs[key] += 1
                for C in CLUSTER_SIZES:
                    byte = vcn * C if isize >= C else vcn * 512
                    lcn = ntfs.runs_lookup(runs, byte // C)
                    if lcn is None:
                        continue
                    S = ioff - (lcn * C + byte % C)
                    if S >= 0 and S % 512 == 0:
                        frag_votes[key][(S, C)] += 1

    # ---- strong evidence: (S, C) -> claimed fragment keys
    claims: dict[int, tuple[int, int, str]] = {}
    frag_keys = set(frags)

    def claim(keys, S, C, src):
        for k in keys:
            if k in frags and k not in claims:
                claims[k] = (S, C, src)

    def indx_support(S, C, keys):
        return sum(frag_votes[k][(S, C)] for k in keys if k in frag_votes)

    # (a) surviving old boot sectors (primary or backup) that are not the current volumes'
    for b in boots:
        if b.offset in current_boot_offs:
            continue
        for S in b.start_candidates():
            C = b.cluster_size
            m_off = S + b.mft_lcn * C
            rec0 = load_record(db, m_off)
            if rec0 and rec0.recno == 0 and m_off not in rec_vol:
                runs = [r for r in data_runs_of(rec0) if r.lcn is not None]
                keys = {S + (r.lcn - r.vcn) * C for r in runs}
                if keys & frag_keys:
                    claim(keys, S, C, "boot+mft0")
                    log(L(f"  Old boot sector + $MFT: start={S} cluster={C}", f"  Eski boot sector + $MFT: başlangıç={S} küme={C}"))
            elif m_off in frag_keys and indx_support(S, C, [m_off]) > 0:
                claim([m_off], S, C, "boot")
                log(L(f"  Old boot sector: start={S} cluster={C}", f"  Eski boot sector: başlangıç={S} küme={C}"))

    # (b) old $MFT record 0 at its own position. Its runlist gives S for every C; pick the C that the
    #     other extents and/or INDX votes confirm. A single-extent MFT alone proves nothing.
    for rec in mft0_records:
        runs = [r for r in data_runs_of(rec) if r.lcn is not None]
        if not runs or runs[0].vcn != 0:
            continue
        best = None
        for C in CLUSTER_SIZES:
            S = rec.offset - runs[0].lcn * C
            if S < 0 or S % 512:
                continue
            keys = [S + (r.lcn - r.vcn) * C for r in runs]
            hits = [k for k in keys[1:] if k in frag_keys]
            score = 10 * len(hits) + indx_support(S, C, [keys[0]] + hits)
            if score and (best is None or score > best[0]):
                best = (score, S, C, [keys[0]] + hits)
        if best:
            claim(best[3], best[1], best[2], "mft0")
            log(L(f"  Old $MFT record 0: start={best[1]} cluster={best[2]} fragments={len(best[3])}/{len(runs)}",
                  f"  Eski $MFT kaydı 0: başlangıç={best[1]} küme={best[2]} parça={len(best[3])}/{len(runs)}"))

    # (d) geometry found from carved files in an earlier run (regeom.py: same type + size pairs agree)
    from .regeom import load_overrides
    for k, (S, C) in load_overrides(case_dir).items():
        claim([k], S, C, "carved")

    # ---- fragments -> geometries
    frag_geom: dict[int, tuple[int, int, str, int]] = {}
    for key in frags:
        if key in claims:
            S, C, src = claims[key]
            frag_geom[key] = (S, C, src, 0)
        elif frag_votes[key]:
            (S, C), n = frag_votes[key].most_common(1)[0]
            if n >= 2 and n >= 0.6 * frag_pairs[key]:
                frag_geom[key] = (S, C, "indx", n)
    # weak fragments: a single INDX vote that agrees with an already established geometry
    established = {(g[0], g[1]) for g in frag_geom.values()}
    for key in frags:
        if key not in frag_geom and frag_votes[key]:
            (S, C), n = frag_votes[key].most_common(1)[0]
            if (S, C) in established:
                frag_geom[key] = (S, C, "indx-weak", n)
    geoms = Counter()
    for key, (S, C, src, n) in frag_geom.items():
        geoms[(S, C)] += len(frags[key])
    old_vols: dict[tuple[int, int], dict] = {}
    for (S, C), cnt in geoms.most_common():
        bt = next((b for b in boots if S in b.start_candidates() and b.cluster_size == C), None)
        # Without an old boot sector the old volume's end is unknown: never bound it by the NEW partition
        # table (a new 100 MB "System Reserved" partition at the same start would cut it to 100 MB).
        size = bt.volume_size() if bt else img.size - S
        v = dict(id=len(volumes), role="old", start=S, cluster_size=C,
                 record_size=rsizes.most_common(1)[0][0] if rsizes else 1024,
                 index_size=idx_sizes.most_common(1)[0][0] if idx_sizes else 4096,
                 size=size, size_source="boot" if bt else "image_end",
                 serial=f"{bt.serial:016X}" if bt else "", geometry_source="", fragments=[],
                 overwrite_map="unverified" if unverified else "ok")
        volumes.append(v)
        old_vols[(S, C)] = v
    # fragments without a confident vote: geometry unconfirmed (flagged per record)
    for key in frags:
        if key in frag_geom:
            continue
        cands = [v for v in old_vols.values() if v["start"] <= key < v["start"] + v["size"]]
        if cands:
            v = max(cands, key=lambda v: v["start"])      # nearest preceding volume start
            frag_geom[key] = (v["start"], v["cluster_size"], "range", 0)
        elif len(old_vols) == 1:
            v = next(iter(old_vols.values()))
            frag_geom[key] = (v["start"], v["cluster_size"], "sole", 0)
    # assign records; duplicate record numbers within a volume: the fragment with the best geometry
    # evidence wins, then the larger one. Fragments of unconfirmed geometry only fill gaps.
    dup = 0
    dups: list[tuple[int, int, int, int]] = []
    for (S, C), v in old_vols.items():
        keys = rank_fragments([k for k, g in frag_geom.items() if (g[0], g[1]) == (S, C)], frag_geom, frags)
        v["fragments"] = [dict(key=k, records=len(frags[k]), source=frag_geom[k][2], votes=frag_geom[k][3],
                               min_recno=min(r for _, r in frags[k]), max_recno=max(r for _, r in frags[k]))
                          for k in keys]
        srcs = Counter(frag_geom[k][2] for k in keys)
        v["geometry_source"] = ",".join(f"{s}:{n}" for s, n in srcs.items())
        seen: dict[int, int] = {}
        unconf = 0
        for k in keys:
            src = frag_geom[k][2]
            for off, recno in frags[k]:
                if recno in seen:
                    dup += 1
                    dups.append((off, v["id"], recno, seen[recno]))
                    continue
                seen[recno] = off
                rec_vol[off] = v["id"]
                rec_src[off] = src
                unconf += src in UNCONFIRMED_SOURCES
        v["records"] = len(seen)
        v["unconfirmed_records"] = unconf
        log(L(f"Old volume {v['id']}: start={S} cluster={C} records={len(seen)} fragments={len(keys)} "
              f"source={v['geometry_source']}" + (f" (records with unconfirmed geometry: {unconf})" if unconf else ""),
              f"Eski birim {v['id']}: başlangıç={S} küme={C} kayıt={len(seen)} parça={len(keys)} "
              f"kaynak={v['geometry_source']}" + (f" (geometrisi doğrulanmamış kayıt: {unconf})" if unconf else "")))
    unassigned = sum(len(m) for k, m in frags.items() if k not in frag_geom)
    if unassigned:
        log(L(f"Records not assigned to any volume: {unassigned}", f"Birime atanamayan kayıt: {unassigned}"))

    # ---- persist
    db.execute("DROP TABLE IF EXISTS rec_volume")
    db.execute("CREATE TABLE rec_volume(off INTEGER PRIMARY KEY, vol INTEGER, recno INTEGER, src TEXT)")
    recnos = dict(rows)
    db.executemany("INSERT INTO rec_volume VALUES(?,?,?,?)",
                   ((o, vid, recnos[o], rec_src.get(o, "")) for o, vid in rec_vol.items()))
    db.execute("CREATE INDEX rec_volume_vr ON rec_volume(vol, recno)")
    db.execute("DROP TABLE IF EXISTS rec_dups")
    db.execute("CREATE TABLE rec_dups(off INTEGER PRIMARY KEY, vol INTEGER, recno INTEGER, winner_off INTEGER)")
    db.executemany("INSERT INTO rec_dups VALUES(?,?,?,?)", dups)
    db.commit()
    result = dict(image=img.path, image_size=img.size, sector_size=sector,
                  partitions=[{k: getattr(p, k) for k in p.__slots__} for p in parts],
                  boots=[dict(offset=b.offset, cluster_size=b.cluster_size, total_sectors=b.total_sectors,
                              mft_lcn=b.mft_lcn, serial=f"{b.serial:016X}") for b in boots],
                  volumes=volumes, duplicate_records=dup, unassigned_records=unassigned,
                  new_allocated_bytes=alloc.total(), new_freed_bytes=suspect.total(),
                  overwrite_map="unverified" if unverified else "ok", unverified_reasons=unverified,
                  image_map=image_map, unread_bytes=unread.total())
    with open(os.path.join(case_dir, "analysis.json"), "w") as f:
        json.dump(result, f, indent=1)
    with open(os.path.join(case_dir, "allocated_ranges.json"), "w") as f:
        json.dump(alloc.to_list(), f)
    with open(os.path.join(case_dir, "suspect_ranges.json"), "w") as f:
        json.dump(suspect.to_list(), f)
    with open(os.path.join(case_dir, "unread_ranges.json"), "w") as f:
        json.dump(unread.to_list(), f)
    img.close()
    db.close()
    return result
