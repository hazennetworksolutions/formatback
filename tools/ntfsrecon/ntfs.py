"""NTFS on-disk structure parsing. Pure functions over bytes; no I/O.

References: libfsntfs documentation (NTFS.asciidoc), Linux fs/ntfs3 layout.h.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

SECTOR = 512

ATTR_STANDARD_INFORMATION = 0x10
ATTR_ATTRIBUTE_LIST = 0x20
ATTR_FILE_NAME = 0x30
ATTR_DATA = 0x80
ATTR_INDEX_ROOT = 0x90
ATTR_INDEX_ALLOCATION = 0xA0
ATTR_BITMAP = 0xB0
ATTR_REPARSE_POINT = 0xC0
ATTR_END = 0xFFFFFFFF

REC_IN_USE = 0x01
REC_DIRECTORY = 0x02

AF_COMPRESSED = 0x0001
AF_ENCRYPTED = 0x4000
AF_SPARSE = 0x8000

FA_REPARSE_POINT = 0x400        # $STANDARD_INFORMATION file attribute
FA_ENCRYPTED = 0x4000
IO_REPARSE_TAG_WOF = 0x80000017
IO_REPARSE_TAG_DEDUP = 0x80000013

NS_POSIX, NS_WIN32, NS_DOS, NS_WIN32_DOS = 0, 1, 2, 3

FILETIME_EPOCH_DIFF = 116444736000000000  # 100ns intervals between 1601-01-01 and 1970-01-01
_FT_1990 = FILETIME_EPOCH_DIFF + 631152000 * 10_000_000    # 1990-01-01
_FT_2040 = FILETIME_EPOCH_DIFF + 2208988800 * 10_000_000   # 2040-01-01

u16 = struct.Struct("<H").unpack_from
u32 = struct.Struct("<I").unpack_from
u64 = struct.Struct("<Q").unpack_from
i8 = struct.Struct("<b").unpack_from


def ref_split(ref: int) -> tuple[int, int]:
    """MFT reference -> (record number, sequence number)."""
    return ref & 0xFFFFFFFFFFFF, ref >> 48


def filetime_to_unix_ns(ft: int) -> int | None:
    if ft <= 0:
        return None
    return (ft - FILETIME_EPOCH_DIFF) * 100


def filetime_iso(ft: int | None) -> str:
    if not ft:
        return ""
    import datetime as _dt
    try:
        secs, rem = divmod(ft - FILETIME_EPOCH_DIFF, 10_000_000)
        t = _dt.datetime(1970, 1, 1, tzinfo=_dt.timezone.utc) + _dt.timedelta(seconds=secs, microseconds=rem // 10)
        return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{rem:07d}Z"
    except (OverflowError, ValueError):
        return f"invalid:{ft}"


def decode_name(b: bytes) -> str:
    """UTF-16LE name -> str. NTFS names are arbitrary 16-bit units: unpaired surrogates are kept as lone
    surrogate code points (escape them with escape_surrogates() before writing them anywhere)."""
    return bytes(b).decode("utf-16-le", errors="surrogatepass")


def has_surrogates(s: str) -> bool:
    return any(0xD800 <= ord(c) <= 0xDFFF for c in s)


def escape_surrogates(s: str) -> str:
    """Lone surrogates -> '%uDCxx' (valid UTF-8 for file names and the manifest)."""
    if not has_surrogates(s):
        return s
    return "".join(f"%u{ord(c):04X}" if 0xD800 <= ord(c) <= 0xDFFF else c for c in s)


def name_utf16_hex(s: str) -> str:
    return s.encode("utf-16-le", errors="surrogatepass").hex()


# --------------------------------------------------------------------------- fixups

def apply_fixup(buf: bytes, usa_ofs: int, usa_count: int, stride: int = SECTOR) -> tuple[bytearray, bool]:
    """Apply the update sequence array. Returns (fixed buffer, all_sectors_ok).

    Sectors whose trailer does not match the USN are left as-is and reported as not ok
    (a torn write); the caller decides whether the record is still usable.
    """
    b = bytearray(buf)
    if usa_count < 2 or usa_ofs + 2 * usa_count > len(b):
        return b, False
    usn = b[usa_ofs:usa_ofs + 2]
    ok = True
    for i in range(1, usa_count):
        end = i * stride
        if end > len(b):
            ok = False
            break
        if b[end - 2:end] != usn:
            ok = False
            continue
        b[end - 2:end] = b[usa_ofs + 2 * i:usa_ofs + 2 * i + 2]
    return b, ok


# --------------------------------------------------------------------------- runlists

@dataclass(frozen=True, slots=True)
class Run:
    vcn: int        # first virtual cluster
    lcn: int | None  # first logical cluster; None = sparse
    length: int     # clusters


def decode_runlist(data: bytes, pos: int, start_vcn: int = 0, limit: int | None = None) -> list[Run]:
    """Decode an NTFS mapping-pairs array. Stops at a 0 header byte or on malformed input."""
    runs: list[Run] = []
    vcn = start_vcn
    lcn = 0
    end = len(data) if limit is None else min(len(data), limit)
    while pos < end:
        hdr = data[pos]
        if hdr == 0:
            break
        lsz, osz = hdr & 0x0F, hdr >> 4
        pos += 1
        if lsz == 0 or lsz > 8 or osz > 8 or pos + lsz + osz > end:
            break
        length = int.from_bytes(data[pos:pos + lsz], "little", signed=False)
        pos += lsz
        if length == 0:
            break
        if osz == 0:
            runs.append(Run(vcn, None, length))
        else:
            delta = int.from_bytes(data[pos:pos + osz], "little", signed=True)
            pos += osz
            lcn += delta
            if lcn < 0:
                break
            runs.append(Run(vcn, lcn, length))
        vcn += length
    return runs


def runs_lookup(runs: list[Run], vcn: int) -> int | None:
    """VCN -> LCN (None if sparse or unmapped)."""
    for r in runs:
        if r.vcn <= vcn < r.vcn + r.length:
            return None if r.lcn is None else r.lcn + (vcn - r.vcn)
    return None


# --------------------------------------------------------------------------- attributes

@dataclass(slots=True)
class Attribute:
    type: int
    name: str
    flags: int
    attr_id: int
    resident: bool
    value: bytes = b""            # resident content
    start_vcn: int = 0
    last_vcn: int = 0
    compression_unit: int = 0
    alloc_size: int = 0
    real_size: int = 0
    init_size: int = 0
    runs: list[Run] = field(default_factory=list)
    truncated: bool = False       # resident value declared longer than the attribute holds


@dataclass(slots=True)
class FileName:
    parent_recno: int
    parent_seq: int
    ctime: int
    mtime: int
    mftime: int
    atime: int
    alloc_size: int
    real_size: int
    flags: int
    namespace: int
    name: str


@dataclass(slots=True)
class StdInfo:
    ctime: int
    mtime: int
    mftime: int
    atime: int
    attrs: int


@dataclass(slots=True)
class AttrListEntry:
    type: int
    name: str
    start_vcn: int
    recno: int
    seq: int
    attr_id: int


@dataclass(slots=True)
class MftRecord:
    offset: int
    recno: int | None
    seq: int
    flags: int
    link_count: int
    base_recno: int
    base_seq: int
    fixup_ok: bool
    size: int
    attrs: list[Attribute]

    @property
    def in_use(self) -> bool:
        return bool(self.flags & REC_IN_USE)

    @property
    def is_dir(self) -> bool:
        return bool(self.flags & REC_DIRECTORY)

    @property
    def is_base(self) -> bool:
        return self.base_recno == 0 and self.base_seq == 0

    def find(self, atype: int, name: str | None = None) -> list[Attribute]:
        return [a for a in self.attrs if a.type == atype and (name is None or a.name == name)]

    def std_info(self) -> StdInfo | None:
        for a in self.find(ATTR_STANDARD_INFORMATION):
            si = parse_std_info(a.value)
            if si:
                return si
        return None

    def file_names(self) -> list[FileName]:
        out = []
        for a in self.find(ATTR_FILE_NAME):
            fn = parse_file_name(a.value)
            if fn:
                out.append(fn)
        return out


def parse_std_info(v: bytes) -> StdInfo | None:
    if len(v) < 0x24:
        return None
    return StdInfo(u64(v, 0)[0], u64(v, 8)[0], u64(v, 0x10)[0], u64(v, 0x18)[0], u32(v, 0x20)[0])


def parse_file_name(v: bytes, off: int = 0) -> FileName | None:
    if len(v) - off < 0x42:
        return None
    nlen = v[off + 0x40]
    ns = v[off + 0x41]
    if ns > 3 or nlen == 0 or off + 0x42 + 2 * nlen > len(v):
        return None
    name = decode_name(v[off + 0x42:off + 0x42 + 2 * nlen])
    pref = u64(v, off)[0]
    precno, pseq = ref_split(pref)
    return FileName(precno, pseq, u64(v, off + 8)[0], u64(v, off + 0x10)[0], u64(v, off + 0x18)[0],
                    u64(v, off + 0x20)[0], u64(v, off + 0x28)[0], u64(v, off + 0x30)[0],
                    u32(v, off + 0x38)[0], ns, name)


def parse_attr_list(v: bytes) -> list[AttrListEntry]:
    out = []
    pos = 0
    while pos + 0x1A <= len(v):
        atype = u32(v, pos)[0]
        rlen = u16(v, pos + 4)[0]
        if atype == 0 or rlen < 0x1A or pos + rlen > len(v):
            break
        nlen, noff = v[pos + 6], v[pos + 7]
        name = ""
        if nlen and pos + noff + 2 * nlen <= len(v):
            name = decode_name(v[pos + noff:pos + noff + 2 * nlen])
        recno, seq = ref_split(u64(v, pos + 0x10)[0])
        out.append(AttrListEntry(atype, name, u64(v, pos + 8)[0], recno, seq, u16(v, pos + 0x18)[0]))
        pos += rlen
    return out


def attribute_list(rec: "MftRecord", read_nonres=None) -> list[AttrListEntry] | None:
    """Entries of the record's $ATTRIBUTE_LIST. None: the record has no attribute list.
    []: it has one but it could not be read (non-resident and no reader, or unreadable)."""
    al = rec.find(ATTR_ATTRIBUTE_LIST)
    if not al:
        return None
    a = al[0]
    if a.resident:
        return parse_attr_list(a.value)
    if read_nonres is None:
        return []
    try:
        return parse_attr_list(read_nonres(a))
    except Exception:  # noqa: BLE001 - a bad list must not abort anything
        return []


def select_extensions(base: "MftRecord", entries: list[AttrListEntry] | None,
                      candidates: list["MftRecord"]) -> tuple[list["MftRecord"], set | None, list[str]]:
    """Pick the extension records that really belong to `base`.

    candidates: records whose header names base.recno as their base record (any generation/state).
    Returns (records, allowed, notes). `allowed` is the set of (type, name, start_vcn, recno) the attribute
    list declares (None = no list could be used: every attribute of the chosen records is taken).
    With a readable list only the exact (recno, seq) pairs it names are used. Without a list, extension
    records are stale leftovers and are ignored. With an unreadable list a heuristic is used (noted).
    """
    notes: list[str] = []
    if entries is None:
        return [], None, notes
    deleted = not base.in_use
    # Windows bumps the sequence number when it frees a record: a deleted base (and its deleted
    # extensions) are one ahead of the references stored before the delete.
    base_seqs = {base.seq, (base.seq - 1) & 0xFFFF} if deleted else {base.seq}
    if entries:
        allowed = {(e.type, e.name, e.start_vcn, e.recno) for e in entries}
        want = {}
        for e in entries:
            if e.recno != base.recno:
                want[e.recno] = e.seq
        chosen = {}
        for c in candidates:
            if c.recno not in want or c.base_recno != base.recno:
                continue
            s = want[c.recno]
            ok_seq = c.seq == s or (deleted and not c.in_use and c.seq == (s + 1) & 0xFFFF)
            if not ok_seq or (c.base_seq and c.base_seq not in base_seqs):
                continue
            prev = chosen.get(c.recno)
            if prev is None or (c.in_use and not prev.in_use):
                chosen[c.recno] = c
        for r in want:
            if r not in chosen:
                notes.append(f"extension_missing:{r}")
        return [chosen[r] for r in sorted(chosen)], allowed, notes
    # list present but unreadable
    notes.append("attrlist_unreadable")
    chosen = {}
    for c in candidates:
        if c.base_recno == base.recno and c.base_seq in base_seqs and (c.in_use or deleted):
            if c.recno not in chosen:
                chosen[c.recno] = c
    return [chosen[r] for r in sorted(chosen)], None, notes


def attr_allowed(a: Attribute, recno: int, allowed: set | None) -> bool:
    return allowed is None or (a.type, a.name, a.start_vcn if not a.resident else 0, recno) in allowed


def reparse_tag(rec: "MftRecord") -> int | None:
    for a in rec.find(ATTR_REPARSE_POINT):
        if a.resident and len(a.value) >= 4:
            return u32(a.value, 0)[0]
        return 0
    return None


def parse_attributes(b: bytes, first: int, used: int) -> list[Attribute]:
    attrs: list[Attribute] = []
    pos = first
    end = min(used, len(b))
    while pos + 16 <= end:
        atype = u32(b, pos)[0]
        if atype == ATTR_END:
            break
        alen = u32(b, pos + 4)[0]
        if alen < 16 or alen % 8 or pos + alen > end:
            break
        nonres = b[pos + 8]
        nlen = b[pos + 9]
        noff = u16(b, pos + 0xA)[0]
        flags = u16(b, pos + 0xC)[0]
        aid = u16(b, pos + 0xE)[0]
        name = ""
        if nlen and noff + 2 * nlen <= alen:
            name = decode_name(b[pos + noff:pos + noff + 2 * nlen])
        if nonres == 0:
            if alen < 0x18:
                break
            vlen = u32(b, pos + 0x10)[0]
            voff = u16(b, pos + 0x14)[0]
            truncated = voff + vlen > alen
            if truncated:
                vlen = max(0, alen - voff)
            attrs.append(Attribute(atype, name, flags, aid, True, bytes(b[pos + voff:pos + voff + vlen]),
                                   truncated=truncated))
        elif nonres == 1:
            if alen < 0x40:
                break
            svcn = u64(b, pos + 0x10)[0]
            lvcn = u64(b, pos + 0x18)[0]
            roff = u16(b, pos + 0x20)[0]
            cu = u16(b, pos + 0x22)[0]
            a = Attribute(atype, name, flags, aid, False, start_vcn=svcn, last_vcn=lvcn, compression_unit=cu,
                          alloc_size=u64(b, pos + 0x28)[0], real_size=u64(b, pos + 0x30)[0],
                          init_size=u64(b, pos + 0x38)[0])
            if roff < alen:
                a.runs = decode_runlist(b, pos + roff, svcn, pos + alen)
            attrs.append(a)
        else:
            break
        pos += alen
    return attrs


def parse_mft_record(raw: bytes, offset: int = 0) -> MftRecord | None:
    """Parse a FILE record (raw bytes, fixups not yet applied)."""
    if len(raw) < 0x30 or raw[:4] != b"FILE":
        return None
    usa_ofs, usa_cnt = u16(raw, 4)[0], u16(raw, 6)[0]
    first_attr = u16(raw, 0x14)[0]
    flags = u16(raw, 0x16)[0]
    used, alloc = u32(raw, 0x18)[0], u32(raw, 0x1C)[0]
    if alloc not in (1024, 2048, 4096) or alloc > len(raw):
        return None
    if usa_cnt != alloc // SECTOR + 1 or usa_ofs < 0x28 or usa_ofs + 2 * usa_cnt > first_attr:
        return None
    if used > alloc or first_attr >= used or first_attr % 8:
        return None
    b, ok = apply_fixup(raw[:alloc], usa_ofs, usa_cnt)
    recno = u32(b, 0x2C)[0] if usa_ofs >= 0x30 else None
    base_recno, base_seq = ref_split(u64(b, 0x20)[0])
    return MftRecord(offset=offset, recno=recno, seq=u16(b, 0x10)[0], flags=flags,
                     link_count=u16(b, 0x12)[0], base_recno=base_recno, base_seq=base_seq,
                     fixup_ok=ok, size=alloc, attrs=parse_attributes(b, first_attr, used))


def mft_header_quick(raw: bytes) -> tuple[int, int] | None:
    """Fast validation for the scanner: returns (record size, record number) or None."""
    if len(raw) < 0x30 or raw[:4] != b"FILE":
        return None
    usa_ofs, usa_cnt = u16(raw, 4)[0], u16(raw, 6)[0]
    first_attr = u16(raw, 0x14)[0]
    used, alloc = u32(raw, 0x18)[0], u32(raw, 0x1C)[0]
    if alloc not in (1024, 2048, 4096):
        return None
    if usa_cnt != alloc // SECTOR + 1 or usa_ofs < 0x28 or usa_ofs + 2 * usa_cnt > first_attr:
        return None
    if used > alloc or first_attr >= used or first_attr % 8:
        return None
    recno = u32(raw, 0x2C)[0] if usa_ofs >= 0x30 else 0xFFFFFFFF
    return alloc, recno


# --------------------------------------------------------------------------- INDX

@dataclass(slots=True)
class IndexEntry:
    recno: int
    seq: int
    fn: FileName
    in_slack: bool


@dataclass(slots=True)
class IndxBlock:
    offset: int
    vcn: int
    size: int
    fixup_ok: bool
    entries: list[IndexEntry]

    def parent_votes(self) -> dict[tuple[int, int], int]:
        votes: dict[tuple[int, int], int] = {}
        for e in self.entries:
            if not e.in_slack:
                k = (e.fn.parent_recno, e.fn.parent_seq)
                votes[k] = votes.get(k, 0) + 1
        return votes

    def owner(self) -> tuple[int, int] | None:
        """Directory (recno, seq) this block belongs to, by majority of live entries."""
        v = self.parent_votes()
        if not v:
            return None
        return max(v.items(), key=lambda kv: kv[1])[0]


def indx_header_quick(raw: bytes) -> int | None:
    """Returns INDX block size if plausible."""
    if len(raw) < 0x40 or raw[:4] != b"INDX":
        return None
    usa_ofs, usa_cnt = u16(raw, 4)[0], u16(raw, 6)[0]
    alloc = u32(raw, 0x18 + 8)[0]
    size = alloc + 0x18
    if size not in (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536):
        return None
    if usa_cnt != size // SECTOR + 1 or usa_ofs < 0x28 or usa_ofs + 2 * usa_cnt > 0x18 + u32(raw, 0x18)[0]:
        return None
    return size


def _plausible_fn(fn: FileName | None) -> bool:
    if fn is None:
        return False
    # Times between 1990 and 2040; namespace already range checked.
    if not (_FT_1990 <= fn.mtime <= _FT_2040 or _FT_1990 <= fn.ctime <= _FT_2040):
        return False
    if any(ord(c) < 0x20 for c in fn.name) or "/" in fn.name:
        return False
    return fn.real_size <= fn.alloc_size or fn.alloc_size == 0


def parse_indx(raw: bytes, offset: int = 0, include_slack: bool = True) -> IndxBlock | None:
    size = indx_header_quick(raw)
    if size is None or len(raw) < size:
        return None
    usa_ofs, usa_cnt = u16(raw, 4)[0], u16(raw, 6)[0]
    b, ok = apply_fixup(raw[:size], usa_ofs, usa_cnt)
    vcn = u64(b, 0x10)[0]
    ent_off = 0x18 + u32(b, 0x18)[0]
    used_end = 0x18 + u32(b, 0x1C)[0]
    entries: list[IndexEntry] = []
    pos = ent_off
    used_end = min(used_end, size)
    while pos + 0x10 <= used_end:
        elen = u16(b, pos + 8)[0]
        klen = u16(b, pos + 0xA)[0]
        eflags = u16(b, pos + 0xC)[0]
        if elen < 0x10 or elen % 8 or pos + elen > size:
            break
        if eflags & 0x02:  # last entry, carries no key
            break
        if klen >= 0x42:
            fn = parse_file_name(b[pos + 0x10:pos + 0x10 + klen])
            if fn:
                recno, seq = ref_split(u64(b, pos)[0])
                entries.append(IndexEntry(recno, seq, fn, False))
        pos += elen
    if include_slack:
        # Old entries left in the slack after the last live entry: scan at 8-byte alignment.
        pos = (used_end + 7) & ~7
        while pos + 0x52 <= size:
            elen = u16(b, pos + 8)[0]
            klen = u16(b, pos + 0xA)[0]
            if 0x52 <= elen <= 0x250 and elen % 8 == 0 and 0x42 <= klen <= elen - 0x10 and pos + elen <= size:
                fn = parse_file_name(b[pos + 0x10:pos + 0x10 + klen])
                if _plausible_fn(fn):
                    recno, seq = ref_split(u64(b, pos)[0])
                    if 16 <= recno < (1 << 40):
                        entries.append(IndexEntry(recno, seq, fn, True))
                        pos += elen
                        continue
            pos += 8
    return IndxBlock(offset, vcn, size, ok, entries)


# --------------------------------------------------------------------------- boot sector

@dataclass(slots=True)
class BootSector:
    offset: int
    bytes_per_sector: int
    cluster_size: int
    total_sectors: int
    mft_lcn: int
    mftmirr_lcn: int
    record_size: int
    index_size: int
    serial: int

    def volume_size(self) -> int:
        return (self.total_sectors + 1) * self.bytes_per_sector

    def start_candidates(self) -> list[int]:
        """Where the volume would start if this is the primary (at start) or the backup (at end)."""
        c = [self.offset]
        back = self.offset - self.total_sectors * self.bytes_per_sector
        if back >= 0:
            c.append(back)
        return c


def _size_from_clusters_field(v: int, cluster: int) -> int:
    return cluster * v if v > 0 else 1 << (-v)


def parse_boot(raw: bytes, offset: int = 0) -> BootSector | None:
    if len(raw) < 512 or raw[3:11] != b"NTFS    " or raw[510:512] != b"\x55\xaa":
        return None
    bps = u16(raw, 0x0B)[0]
    spc = raw[0x0D]
    if bps not in (512, 1024, 2048, 4096):
        return None
    if spc > 0x80:
        spc = 1 << (256 - spc)
    if spc == 0 or spc & (spc - 1):
        return None
    cs = bps * spc
    rec = _size_from_clusters_field(i8(raw, 0x40)[0], cs)
    idx = _size_from_clusters_field(i8(raw, 0x44)[0], cs)
    if rec not in (1024, 2048, 4096) or idx not in (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536):
        return None
    return BootSector(offset, bps, cs, u64(raw, 0x28)[0], u64(raw, 0x30)[0], u64(raw, 0x38)[0],
                      rec, idx, u64(raw, 0x48)[0])


# --------------------------------------------------------------------------- partitions

@dataclass(slots=True)
class Partition:
    index: int
    scheme: str      # mbr / ebr / gpt
    type: str        # hex type or GUID
    start: int       # bytes
    size: int        # bytes


GPT_BASIC_DATA = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7"


def _guid(b: bytes) -> str:
    a, b2, c = struct.unpack_from("<IHH", b, 0)
    return f"{a:08X}-{b2:04X}-{c:04X}-{b[8:10].hex().upper()}-{b[10:16].hex().upper()}"


def parse_partitions(read, sector: int = SECTOR) -> list[Partition]:
    """read(offset, size) -> bytes. Parses MBR (+ extended chain) or GPT."""
    mbr = read(0, sector)
    if len(mbr) < 512 or mbr[510:512] != b"\x55\xaa":
        return []
    parts: list[Partition] = []
    entries = [mbr[0x1BE + 16 * i:0x1BE + 16 * (i + 1)] for i in range(4)]
    if any(e[4] == 0xEE for e in entries):
        hdr = read(sector, sector)
        if hdr[:8] == b"EFI PART":
            lba, num, esz = u64(hdr, 0x48)[0], u32(hdr, 0x50)[0], u32(hdr, 0x54)[0]
            if not (0 < num <= 1024 and 128 <= esz <= 4096):   # bogus header: never read gigabytes
                return parts
            table = read(lba * sector, num * esz)
            for i in range(num):
                e = table[i * esz:(i + 1) * esz]
                if len(e) < 0x38 or e[:16] == b"\0" * 16:
                    continue
                first, last = u64(e, 0x20)[0], u64(e, 0x28)[0]
                parts.append(Partition(i + 1, "gpt", _guid(e[:16]), first * sector, (last - first + 1) * sector))
        return parts
    ext_base = None
    for i, e in enumerate(entries):
        ptype, start, cnt = e[4], u32(e, 8)[0], u32(e, 12)[0]
        if ptype == 0 or cnt == 0:
            continue
        if ptype in (0x05, 0x0F, 0x85):
            ext_base = start
            continue
        parts.append(Partition(i + 1, "mbr", f"0x{ptype:02X}", start * sector, cnt * sector))
    idx = 5
    cur = ext_base
    seen = set()
    while cur is not None and cur not in seen and len(seen) < 256:
        seen.add(cur)
        ebr = read(cur * sector, sector)
        if len(ebr) < 512 or ebr[510:512] != b"\x55\xaa":
            break
        e1, e2 = ebr[0x1BE:0x1CE], ebr[0x1CE:0x1DE]
        if e1[4] and u32(e1, 12)[0]:
            parts.append(Partition(idx, "ebr", f"0x{e1[4]:02X}", (cur + u32(e1, 8)[0]) * sector, u32(e1, 12)[0] * sector))
            idx += 1
        cur = ext_base + u32(e2, 8)[0] if e2[4] in (0x05, 0x0F, 0x85) and u32(e2, 12)[0] else None
    return parts
