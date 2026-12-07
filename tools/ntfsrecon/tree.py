"""Rebuild the directory tree of one volume from its MFT records, naming lost parent directories
from surviving INDX entries."""
from __future__ import annotations

import json
import os
from collections import Counter, defaultdict

from . import ntfs
from .i18n import L
from .analyze import Image, Ranges, read_nonresident

ROOT = 5
FN_DIR_FLAG = 0x10000000
ORPHANS = "$ORPHANS"
NS_PREF = {ntfs.NS_WIN32: 0, ntfs.NS_WIN32_DOS: 0, ntfs.NS_POSIX: 1, ntfs.NS_DOS: 2}


class Node:
    __slots__ = ("key", "recno", "seq", "off", "name", "parent", "is_dir", "in_use", "placeholder",
                 "si", "fn", "size", "name_source", "extra_names", "children", "has_al", "exts",
                 "ext_allowed", "ext_notes", "fixup_ok", "src", "reparse")

    def __init__(self, key, recno, seq):
        self.key = key
        self.recno = recno
        self.seq = seq
        self.off = None
        self.name = None
        self.parent = None          # (recno, seq) as referenced
        self.is_dir = False
        self.in_use = True
        self.placeholder = False
        self.si = None
        self.fn = None
        self.size = 0
        self.name_source = "mft"
        self.extra_names = ()       # other (parent_recno, name) hard links
        self.children = []
        self.has_al = False
        self.exts = ()              # offsets of the extension records that belong to this base record
        self.ext_allowed = None     # attribute-list selection (see ntfs.select_extensions)
        self.ext_notes = ()
        self.fixup_ok = True
        self.src = ""               # geometry source of the record's fragment
        self.reparse = None


def best_name(fns: list[ntfs.FileName]) -> ntfs.FileName | None:
    if not fns:
        return None
    return min(fns, key=lambda f: NS_PREF.get(f.namespace, 3))


def seq_matches(real: Node, ps: int) -> bool:
    """Does reference sequence `ps` designate the record `real`? Windows bumps the sequence number
    when it frees a record, so a deleted record is one ahead of references made while it lived."""
    return ps == 0 or real.seq == ps or (not real.in_use and real.seq == (ps + 1) & 0xFFFF)


class Tree:
    def __init__(self, vol: dict):
        self.vol = vol
        self.nodes: dict = {}               # recno -> real Node; (recno, seq) -> placeholder Node
        self.ext: dict[int, list[int]] = defaultdict(list)   # base recno -> extension record offsets
        self.stats = Counter()

    # ---- resolution
    def parent_key(self, n: Node):
        if n.parent is None or n.key == ROOT:
            return None
        pr, ps = n.parent
        if pr == ROOT:
            return ROOT
        real = self.nodes.get(pr)
        if real is not None and not real.placeholder and real.is_dir and seq_matches(real, ps):
            return pr
        k = (pr, ps)
        return k if k in self.nodes else None

    def resolvable(self, recno: int, seq: int) -> bool:
        real = self.nodes.get(recno)
        return recno == ROOT or (real is not None and real.is_dir and seq_matches(real, seq))

    def path_parts(self, n: Node) -> tuple[list[str], bool]:
        """Returns (components from volume root, reached_root)."""
        parts: list[str] = []
        seen = set()
        cur = n
        while True:
            if cur.key == ROOT:
                return parts[::-1], True
            if cur.key in seen or len(parts) > 512:
                return [ORPHANS, f"$LOOP_{cur.recno}"] + parts[::-1], False
            seen.add(cur.key)
            parts.append(cur.name or f"$REC_{cur.recno}")
            pk = self.parent_key(cur)
            if pk is None:
                top = parts.pop()  # unresolved: hang it under $ORPHANS/<lost parent>
                lost = f"$DIR_{cur.parent[0]}" if cur.parent else "$NOPARENT"
                return [ORPHANS, lost, top] + parts[::-1], False
            cur = self.nodes[pk]


def _load(db, off):
    row = db.execute("SELECT raw FROM records WHERE off=?", (off,)).fetchone()
    return ntfs.parse_mft_record(row[0], off) if row else None


def _apply_names(n: Node, fns: list[ntfs.FileName]) -> None:
    fn = best_name(fns)
    if fn is None:
        return
    n.fn = fn
    n.name = fn.name
    n.parent = (fn.parent_recno, fn.parent_seq)
    links = []
    for f in fns:
        if f is fn or f.namespace == ntfs.NS_DOS:
            continue
        if (f.parent_recno, f.parent_seq, f.name) == (fn.parent_recno, fn.parent_seq, fn.name):
            continue
        links.append((f.parent_recno, f.name))
    n.extra_names = tuple(links)


def build_tree(db, vol: dict, case_dir: str, log=lambda *a: None, img: Image | None = None) -> Tree:
    t = Tree(vol)
    vid = vol["id"]
    S, C = vol["start"], vol["cluster_size"]
    for off, raw, src in db.execute(
            "SELECT r.off, r.raw, v.src FROM rec_volume v JOIN records r ON r.off=v.off WHERE v.vol=?", (vid,)):
        try:
            rec = ntfs.parse_mft_record(raw, off)
        except Exception:  # noqa: BLE001 - one malformed record must never stop the tree
            t.stats["unparsable_records"] += 1
            continue
        if rec is None or rec.recno is None:
            continue
        if not rec.is_base:
            t.ext[rec.base_recno].append(off)
            continue
        n = Node(rec.recno, rec.recno, rec.seq)
        n.off = off
        n.src = src or ""
        n.is_dir = rec.is_dir
        n.in_use = rec.in_use
        n.fixup_ok = rec.fixup_ok
        n.si = rec.std_info()
        n.has_al = bool(rec.find(ntfs.ATTR_ATTRIBUTE_LIST))
        n.reparse = ntfs.reparse_tag(rec)
        _apply_names(n, rec.file_names())
        data = [a for a in rec.find(ntfs.ATTR_DATA, "")]
        if data:
            a = min(data, key=lambda a: a.start_vcn)
            n.size = len(a.value) if a.resident else a.real_size
        elif n.fn:
            n.size = n.fn.real_size
        t.nodes[rec.recno] = n
        t.stats["records"] += 1
    t.stats["extension_records"] = sum(len(v) for v in t.ext.values())

    # ---- base records with an $ATTRIBUTE_LIST: pick exactly the extension records it names, then merge
    #      every $FILE_NAME (a long name may live in an extension while the base holds only the DOS name)
    holder = {"img": img, "own": False}

    def read_al(a):
        # non-resident attribute lists are rare: open the image only when one is met
        if holder["img"] is None:
            from .scan import meta_get
            holder["img"], holder["own"] = Image(meta_get(db, "image")), True
        return read_nonresident(holder["img"], a, S, C, limit=1 << 20)

    try:
        for n in list(t.nodes.values()):
            if not n.has_al:
                continue
            try:
                base = _load(db, n.off)
                cands = [r for r in (_load(db, o) for o in t.ext.get(n.recno, ())) if r is not None]
                entries = ntfs.attribute_list(base, read_al)
                recs, allowed, notes = ntfs.select_extensions(base, entries, cands)
                n.exts = tuple(r.offset for r in recs)
                n.ext_allowed = allowed
                n.ext_notes = tuple(notes)
                fns = base.file_names()
                datas = list(base.find(ntfs.ATTR_DATA, ""))
                for r in recs:
                    n.fixup_ok = n.fixup_ok and r.fixup_ok
                    for a in r.find(ntfs.ATTR_FILE_NAME):
                        if ntfs.attr_allowed(a, r.recno, allowed):
                            fn = ntfs.parse_file_name(a.value)
                            if fn:
                                fns.append(fn)
                    datas += [a for a in r.find(ntfs.ATTR_DATA, "") if ntfs.attr_allowed(a, r.recno, allowed)]
                _apply_names(n, fns)
                if datas:
                    a = min(datas, key=lambda a: a.start_vcn)
                    if a.start_vcn == 0:
                        n.size = len(a.value) if a.resident else a.real_size
            except Exception as e:  # noqa: BLE001
                n.ext_notes = (f"attrlist_error:{type(e).__name__}",)
    finally:
        if holder["own"]:
            holder["img"].close()

    # ---- the volume root always exists (a placeholder if its record is lost)
    if ROOT not in t.nodes:
        r = Node(ROOT, ROOT, 0)
        r.placeholder, r.is_dir, r.name = True, True, ""
        t.nodes[ROOT] = r

    # ---- missing parents -> placeholders named from INDX entries
    alloc = suspect = None
    if vol["role"] == "old":
        for fname in ("allocated_ranges.json", "suspect_ranges.json"):
            p = os.path.join(case_dir, fname)
            if os.path.exists(p):
                with open(p) as f:
                    rs = Ranges(json.load(f))
                if fname.startswith("alloc"):
                    alloc = rs
                else:
                    suspect = rs
    lo, hi = vol["start"], vol["start"] + vol["size"]

    def missing_refs():
        miss = set()
        for n in list(t.nodes.values()):
            if n.parent and n.key != ROOT and t.parent_key(n) is None:
                miss.add(n.parent)
        return miss

    index_names: dict[int, list[tuple]] = defaultdict(list)    # recno -> [(seq, FileName, in_slack)]
    if missing_refs():
        for off, raw in db.execute("SELECT off, raw FROM indx WHERE off>=? AND off<?", (lo, hi)):
            # blocks in space the new file system wrote (now or earlier) hold new-generation entries
            if (alloc is not None and alloc.contains(off)) or (suspect is not None and suspect.contains(off)):
                continue
            try:
                blk = ntfs.parse_indx(raw, off)
            except Exception:  # noqa: BLE001
                continue
            if not blk:
                continue
            for e in blk.entries:
                # only directories that cannot be resolved to a surviving record are wanted
                if e.fn.flags & FN_DIR_FLAG and not t.resolvable(e.recno, e.seq):
                    index_names[e.recno].append((e.seq, e.fn, e.in_slack))

    def pick_name(pr, ps):
        groups: dict[tuple, list] = {}
        for seq, fn, slack in index_names.get(pr, ()):
            if ps and seq != ps:
                continue
            k = (fn.name, fn.parent_recno, fn.parent_seq)
            g = groups.get(k)
            if g is None:
                groups[k] = g = [False, 0, 3, fn]
            g[0] = g[0] or not slack
            g[1] += 1
            pref = NS_PREF.get(fn.namespace, 3)
            if pref < g[2]:
                g[2], g[3] = pref, fn
        if not groups:
            return None
        # live entries first, then long names over DOS names, then the most frequent (vote across blocks)
        best = min(groups.values(), key=lambda g: (not g[0], g[2], -g[1], g[3].name))
        return best[3]

    for _round in range(64):
        miss = missing_refs()
        added = 0
        for pr, ps in sorted(miss):
            key = (pr, ps)
            if key in t.nodes:
                continue
            ph = Node(key, pr, ps)
            ph.placeholder = True
            ph.is_dir = True
            fn = pick_name(pr, ps)
            if fn is not None:
                ph.name, ph.parent, ph.fn, ph.name_source = fn.name, (fn.parent_recno, fn.parent_seq), fn, "indx"
                t.stats["dirs_named_from_indx"] += 1
            else:
                ph.name = f"$DIR_{pr}"
                ph.name_source = "none"
                t.stats["dirs_unnamed"] += 1
            t.nodes[key] = ph
            added += 1
        if not added:
            break
    for n in t.nodes.values():
        pk = t.parent_key(n)
        if pk is not None:
            t.nodes[pk].children.append(n.key)
    st = t.stats
    log(L(f"Tree: {st['records']} records, lost folders named from INDX: {st['dirs_named_from_indx']}, "
          f"still unnamed: {st['dirs_unnamed']}",
          f"Ağaç: {st['records']} kayıt, INDX'ten adlandırılan kayıp klasör: {st['dirs_named_from_indx']}, "
          f"adı bulunamayan: {st['dirs_unnamed']}"))
    return t


def is_system(n: Node, parts: list[str]) -> bool:
    """NTFS metadata files ($MFT, $Bitmap, ... and everything under $Extend). $RECYCLE.BIN is user data."""
    if not n.placeholder and n.recno < 16:
        return True
    return bool(parts) and parts[0] == "$Extend"
