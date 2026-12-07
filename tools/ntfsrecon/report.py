"""One self-contained static HTML report per disk: OUT/REPORT.html.

English by default, Turkish with FORMATBACK_LANG=tr (see i18n.py); the file name stays REPORT.html.

Inputs (all optional except the output dir itself):
    CASE/analysis.json                       partitions, volumes, geometry, overwrite map
    CASE/../source_id.txt, map_summary.txt   disk identity and ddrescue result (also looked up in CASE/)
    OUT/summary.json, OUT/VOL*.manifest.csv  named files
    OUT/validation.csv, validation.summary.json
    OUT/CARVED.manifest.csv, CARVED.summary.json   carved files
Manifests are streamed; per-row work is O(1) and the kept state is bounded (counters, capped heaps, capped dicts).
No external resources; a few lines of inline JS filter the long tables.
"""
from __future__ import annotations

import csv
import heapq
import html
import json
import os
import re
import time
from collections import Counter, defaultdict

from .i18n import L, get_lang
from .validate import UNREC_PREFIXES

LIST_CAP = 500
FOLDER_CAP = 200_000          # distinct folder prefixes kept before pruning the smallest
EXT_CAP = 5_000
OTHER_EXT = "\0other"         # bucket key once EXT_CAP distinct extensions were seen

# Texts are (English, Turkish) pairs, picked at render time.
STATUS_INFO = {
    "OK": (("Good", "Sağlam"),
           ("All of the file's data was read, it does not overlap anything the new system wrote, and its file type "
            "signature is correct. It looks complete and intact.",
            "Dosyanın verisi tam okundu, yeni sistemin yazdığı hiçbir alanla çakışmıyor ve dosya türü "
            "imzası doğru. Tam ve sağlam görünüyor."), "good"),
    "SUSPECT": (("Suspect", "Şüpheli"),
                ("The content may be wrong: the new system wrote to this file's area at some point and deleted it "
                 "again (this happens during a Windows install), or the file record was only partly read. "
                 "Open it and check.",
                 "İçerik yanlış olabilir: dosyanın durduğu alana yeni sistem bir ara yazıp sonra silmiş "
                 "(Windows kurulumunda olur) ya da dosya kaydı yarım okunmuş. Açıp kontrol edin."), "warn"),
    "PARTIAL": (("Partly overwritten", "Kısmen üzerine yazılmış"),
                ("The new file system wrote over part of this file. The file is partly damaged; photos and videos "
                 "sometimes still open partly.",
                 "Dosyanın bir kısmının üstüne yeni dosya sistemi yazmış. Dosya kısmen "
                 "bozuk; fotoğraf ve videolar bazen kısmen açılır."), "bad"),
    "OVERWRITTEN": (("Fully overwritten", "Tamamen üzerine yazılmış"),
                    ("The new file system wrote over (almost) all of this file's data. The name and dates are "
                     "right, but the content belongs to another file.",
                     "Dosyanın (neredeyse) bütün verisinin üstüne yeni dosya sistemi "
                     "yazmış. Adı ve tarihleri doğru ama içeriği başka bir dosyaya ait."), "bad"),
    "ZEROED": (("Content wiped (zeros)", "İçeriği silinmiş (sıfır)"),
               ("The area holding this file's data is all zeros: the disk wiped it during the format (SSD/TRIM, "
                "full format or a wipe). The name and dates are right, but the content cannot come back.",
                "Dosyanın verisinin durduğu alan tamamen sıfır: disk format sırasında "
                "bu alanı silmiş (SSD/TRIM, tam format ya da temizleme). Adı ve tarihleri "
                "doğru ama içeriği geri gelmez."), "bad"),
    "INCOMPLETE": (("Incomplete", "Eksik"),
                   ("Part of the information about where this file lives on the disk is lost or makes no sense; "
                    "part of the file is unknown. Often nothing can be written at all.",
                    "Dosyanın diskteki yerini anlatan bilgilerin bir kısmı kayıp ya da mantıksız; dosyanın "
                    "bir bölümü bilinmiyor. Çoğu zaman hiç yazılamaz."), "bad"),
    "BAD_SIGNATURE": (("Signature mismatch", "İmza tutmuyor"),
                      ("The first bytes of the file do not match its type (e.g. a .jpg that does not start like a "
                       "JPEG): most likely damaged. Open it and check.",
                       "Dosyanın ilk baytları türüne uymuyor (ör. .jpg ama JPEG gibi başlamıyor): "
                       "büyük olasılıkla bozuk. Açıp kontrol edin."), "warn"),
    "ENCRYPTED": (("Encrypted (EFS)", "Şifreli (EFS)"),
                  ("Encrypted with Windows EFS; the encrypted form was copied. Opening it needs the certificate of "
                   "the old Windows user.",
                   "Windows EFS ile şifrelenmiş; şifreli hali kopyalandı. Açmak için eski Windows "
                   "kullanıcısının sertifikası gerekir."), "warn"),
    "UNVERIFIED": (("Not verified", "Doğrulanamadı"),
                   ("The usage map of the new system could not be read, so we could not check whether this file "
                    "was overwritten. It may be fine; open it and check.",
                    "Yeni sistemin doluluk haritası okunamadığı için üzerine yazılıp yazılmadığı "
                    "kontrol edilemedi. Sağlam olabilir; açıp kontrol edin."), "warn"),
    "ERROR": (("Error", "Hata"),
              ("An error happened while writing this record (details in the notes column of the manifest).",
               "Bu kayıt yazılırken hata oluştu (ayrıntı manifest'in notes sütununda)."), "bad"),
    "NO_DATA_ATTR": (("No data", "Veri yok"),
                     ("The file record has no data part; it was written as an empty file.",
                      "Dosya kaydında veri bölümü yok; boş dosya olarak yazıldı."), "muted"),
    "DIR": (("Folder", "Klasör"),
            ("A folder rebuilt from its own record.", "Kendi kaydından kurulan klasör."), "muted"),
    "PLACEHOLDER": (("Rebuilt folder", "Yeniden kurulan klasör"),
                    ("A folder whose record is lost; its name was found in leftover folder indexes (INDX), "
                     "or it was created as $DIR_number.",
                     "Kaydı kaybolmuş klasör; adı klasör dizini kalıntılarından (INDX) "
                     "bulundu ya da $DIR_numara olarak kuruldu."), "muted"),
}
STATUS_ORDER = ["OK", "SUSPECT", "UNVERIFIED", "ENCRYPTED", "BAD_SIGNATURE", "PARTIAL", "OVERWRITTEN", "ZEROED",
                "INCOMPLETE",
                "ERROR", "NO_DATA_ATTR", "DIR", "PLACEHOLDER"]
PROBLEM = ["OVERWRITTEN", "ZEROED", "PARTIAL", "SUSPECT", "BAD_SIGNATURE", "INCOMPLETE", "ERROR", "UNVERIFIED"]
NON_FILE = {"DIR", "PLACEHOLDER"}

CHECK_INFO = {
    "ok": (("Intact", "Sağlam"),
           ("The inner structure is consistent from start to end (e.g. PNG/ZIP CRCs are right, the JPEG has its "
            "end).",
            "İç yapı baştan sona tutarlı (ör. PNG/ZIP CRC'leri doğru, JPEG'in sonu var)."), "good"),
    "truncated": (("Cut short", "Kesik"),
                  ("The structure starts correctly but the end of the file is missing.",
                   "Yapı doğru başlıyor ama dosyanın sonu eksik."), "warn"),
    "corrupt": (("Damaged", "Bozuk"),
                ("Clear damage was found inside the file (CRC error, other data mixed in, missing signature ...). "
                 "It will most likely not open, or open with errors.",
                 "Dosyanın içinde kesin bozulma bulundu (CRC hatası, araya başka veri karışmış, imza yok "
                 "...). Büyük olasılıkla açılmaz ya da hatalı açılır."), "bad"),
    "unsupported": (("Not checked", "Denetlenemedi"),
                    ("This type cannot be checked automatically, or its inner structure was not recognized. "
                     "If it matters, open it and look.",
                     "Bu tür otomatik denetlenemiyor ya da iç yapısı tanınmadı. Önemliyse açıp "
                     "bakın."), "muted"),
    "missing": (("Not on disk", "Diskte yok"),
                ("Listed, but the file is not in the output folder.",
                 "Listede var ama çıktı klasöründe dosya yok."), "bad"),
    "empty": (("Empty", "Boş"), ("0 bytes.", "0 bayt."), "muted"),
}
CHECK_ORDER = ["ok", "truncated", "corrupt", "unsupported", "missing", "empty"]
CARVE_INFO = {
    "KEPT": (("Kept", "Saklandı"),
             ("A newly found file that is not among the files recovered by name; in the CARVED folder.",
              "Adıyla kurtarılanlarda olmayan, yeni bulunan dosya; CARVED klasöründe.")),
    "DUP_NAMED": (("Already recovered by name", "Zaten adıyla kurtarılmış"),
                  ("Identical to a file recovered by name (same SHA-256); not kept again.",
                   "Adıyla kurtarılan bir dosyanın aynısı (SHA-256 aynı); tekrar saklanmadı.")),
    "NEW_FS": (("Belongs to the new system", "Yeni sisteme ait"),
               ("A file of the current (new) system; skipped.", "Şimdiki (yeni) sistemin dosyası; atlandı.")),
    "DUP_HASH": (("Duplicate among carved", "Kazınanlarda kopya"),
                 ("An identical file was already carved; only one copy was kept.",
                  "Kazınan dosyalar arasında aynısı var; tek kopya saklandı.")),
    "ERROR": (("Error", "Hata"), ("An error happened while processing this file.",
                                   "Bu dosya işlenirken hata oluştu.")),
}
# ddrescuelog -t field -> Turkish label (the English label is the field name itself)
MAP_NAMES = {"current pos": "son konum", "domain size": "alan boyutu", "rescued": "okunan",
             "non-tried": "denenmemiş", "non-trimmed": "kırpılmamış", "non-scraped": "kazınmamış",
             "bad-sector": "okunamayan sektör", "bad areas": "okunamayan alan", "current status": "durum"}
ID_FIELDS = [("model", ("Model", "Model")),
             ("ata_serial", ("Serial number", "Seri numarası")),
             ("wwn", ("WWN", "WWN")),
             ("size", ("Size", "Boyut")),
             ("logical_sector", ("Logical sector", "Mantıksal sektör")),
             ("physical_sector", ("Physical sector", "Fiziksel sektör")),
             ("transport", ("Connection", "Bağlantı")),
             ("first_seen_as", ("Seen as device", "Görüldüğü aygıt")),
             ("started", ("Imaging started", "İmaj başlangıcı")),
             ("finished", ("Imaging finished", "İmaj bitişi")),
             ("image_b3", ("Image hash (BLAKE3)", "İmaj özeti (BLAKE3)")),
             ("host", ("Computer", "Bilgisayar"))]


def _pick(entry: tuple) -> tuple:
    """Resolve the (English, Turkish) pairs of a *_INFO entry for the current language."""
    return tuple(L(*x) if isinstance(x, tuple) else x for x in entry)


def status_info(s: str) -> tuple:
    """-> (label, explanation, css class) of a manifest status."""
    return _pick(STATUS_INFO[s]) if s in STATUS_INFO else (s, "", "muted")


def check_info(c: str) -> tuple:
    """-> (label, explanation, css class) of a validation result."""
    return _pick(CHECK_INFO[c]) if c in CHECK_INFO else (c, "", "muted")


def carve_info(s: str) -> tuple:
    """-> (label, explanation) of a carving status."""
    return _pick(CARVE_INFO[s]) if s in CARVE_INFO else (s, "")


def map_name(k: str) -> str:
    return L(k, MAP_NAMES.get(k, k))


# --------------------------------------------------------------------------- formatting
# English: 1,234,567 / 1.50 GB / 33.3%     Turkish: 1.234.567 / 1,50 GB / %33,3

def fmt_int(n) -> str:
    try:
        s = f"{int(n):,}"
    except (TypeError, ValueError):
        return str(n)
    return L(s, s.replace(",", "."))


def fmt_bytes(b) -> str:
    try:
        b = int(b)
    except (TypeError, ValueError):
        return ""
    for unit, k in (("TB", 1e12), ("GB", 1e9), ("MB", 1e6), ("KB", 1e3)):
        if b >= k:
            s = f"{b / k:.2f} {unit}"
            return L(s, s.replace(".", ","))
    return f"{b} B"


def _pct_text(x) -> str:
    """A percentage given as text or number, e.g. 99.99 -> '99.99%' / '%99.99'."""
    return L(f"{x}%", f"%{x}")


def fmt_pct(a, b) -> str:
    if not b:
        return "—"
    s = f"{100 * a / b:.1f}"
    return L(f"{s}%", "%" + s.replace(".", ","))

def esc(x) -> str:
    return html.escape("" if x is None else str(x), quote=True)


def _int(x) -> int:
    try:
        return int(x)
    except (TypeError, ValueError):
        return 0


def _open_csv(path):
    return open(path, encoding="utf-8", errors="replace", newline="")


# --------------------------------------------------------------------------- inputs

def read_kv(path: str) -> dict:
    out = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                if "=" in line:
                    k, v = line.rstrip("\n").split("=", 1)
                    out.setdefault(k.strip(), v.strip())
    except OSError:
        pass
    return out


def parse_map_summary(text: str) -> dict:
    """ddrescuelog -t output -> {name: (size, areas, pct)} (tolerant of format changes)."""
    res = {}
    for line in text.splitlines():
        for part in re.split(r",\s+(?=[a-z][a-z -]*:)", line.strip()):
            m = re.match(r"([a-z][a-z -]*?):\s*([\d.]+\s*[kMGTP]?i?B)(?:,\s*in\s+(\d+)\s+area\(s\))?"
                         r"(?:\s*\(\s*([\d.]+)%\))?", part.strip())
            if m:
                res[m.group(1)] = (m.group(2), m.group(3), m.group(4))
                continue
            m = re.match(r"([a-z][a-z -]*?):\s*(\S.*)$", part.strip())
            if m and m.group(1) == "current status":
                res[m.group(1)] = (m.group(2), None, None)
    return res


def _load_json(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


class TopN:
    """Keeps the N largest items by key (O(N) memory)."""

    def __init__(self, n=LIST_CAP):
        self.n, self.h, self.i, self.total = n, [], 0, 0

    def add(self, key, item):
        self.total += 1
        self.i += 1
        if len(self.h) < self.n:
            heapq.heappush(self.h, (key, self.i, item))
        elif key > self.h[0][0]:
            heapq.heapreplace(self.h, (key, self.i, item))

    def items(self):
        return [x[2] for x in sorted(self.h, key=lambda x: (-x[0], x[1]))]


def _prune(d: dict, keep: int):
    for k, _ in sorted(d.items(), key=lambda kv: kv[1][0])[:len(d) - keep]:
        del d[k]


class Named:
    def __init__(self):
        self.status = defaultdict(Counter)          # tag -> status -> count
        self.bytes = defaultdict(Counter)           # tag -> status -> bytes
        self.ext = {}                               # ext -> [count, bytes, ok, ok_bytes]
        self.folders = {1: {}, 2: {}}               # depth -> key -> [ok, ok_bytes]
        self.folders_pruned = False
        self.lists = {s: TopN() for s in PROBLEM + ["ENCRYPTED"]}
        self.special = Counter()
        self.notes = Counter()
        self.tags = []

    def add(self, tag: str, r: dict):
        st = r.get("status") or ""
        if r.get("is_dir") == "1" and st not in NON_FILE:
            st = st or "DIR"
        self.status[tag][st] += 1
        if st in NON_FILE:
            return
        size = _int(r.get("size"))
        self.bytes[tag][st] += size
        path = r.get("path") or ""
        old = tag.endswith("_old")
        first = path.split("/", 1)[0]
        if first in ("$ORPHANS", "$DELETED", "$LONGPATH"):
            self.special[(old, first)] += 1
        for n in (r.get("notes") or "").split(";"):
            if n in ("geometry_unconfirmed", "name_escaped", "long_path", "efs_encrypted_raw"):
                self.notes[(old, n)] += 1
        ext = os.path.splitext(path)[1].lower().lstrip(".")
        e = self.ext.get((old, ext))
        if e is None:
            if len(self.ext) >= EXT_CAP:
                ext = OTHER_EXT
                e = self.ext.setdefault((old, ext), [0, 0, 0, 0])
            else:
                e = self.ext[(old, ext)] = [0, 0, 0, 0]
        e[0] += 1
        e[1] += size
        if st == "OK":
            e[2] += 1
            e[3] += size
            parts = path.split("/")[:-1]
            for d in (1, 2):
                if len(parts) >= d:
                    fd = self.folders[d]
                    k = (tag, "/".join(parts[:d]))
                    v = fd.get(k)
                    if v is None:
                        if len(fd) >= FOLDER_CAP:
                            _prune(fd, FOLDER_CAP // 2)
                            self.folders_pruned = True
                        v = fd[k] = [0, 0]
                    v[0] += 1
                    v[1] += size
        if st in self.lists:
            self.lists[st].add(size, (f"{tag}/{path}", size, r.get("notes") or "", r.get("si_modified") or ""))


class Valid:
    def __init__(self):
        self.cross = defaultdict(Counter)           # manifest_status -> check -> n
        self.by_check = Counter()
        self.ext = defaultdict(Counter)             # (source, ext) -> check -> n
        self.fail = {c: TopN() for c in ("corrupt", "truncated", "missing")}
        self.unrec = 0
        self.checkers = Counter()
        self.lookup = {}                            # path -> check (only for listed problem files)
        self.ext_opinion = Counter()
        self.files = 0

    def add(self, r: dict, want: set):
        c = r.get("check") or ""
        ms = r.get("manifest_status") or ""
        self.files += 1
        self.by_check[c] += 1
        self.cross[ms][c] += 1
        self.ext[(r.get("source") or "", r.get("ext") or "")][c] += 1
        d = r.get("detail") or ""
        if c == "unsupported" and d.startswith(UNREC_PREFIXES):
            self.unrec += 1
        ch = r.get("checker") or ""
        self.checkers[ch.split("+")[0] or "-"] += 1
        if "+" in ch or ch in ("ffprobe", "pdfinfo"):
            self.ext_opinion["error" if (": ERROR" in d or ": HATA" in d) else "ok"] += 1
        if c in self.fail:
            self.fail[c].add(_int(r.get("size")), (r.get("path") or "", r.get("size") or "", ms, d,
                                                   r.get("source") or ""))
        p = r.get("path") or ""
        if p in want:
            self.lookup[p] = (c, d)


# --------------------------------------------------------------------------- HTML pieces

CSS = """
:root{--bg:#fbfbfa;--fg:#1d1f21;--muted:#666b70;--card:#fff;--line:#e3e3e0;--accent:#1f5fa8;
--good:#1e7a3c;--good-bg:#e7f4ea;--warn:#8a5a00;--warn-bg:#fdf3dc;--bad:#a12622;--bad-bg:#fbe7e6;--mut-bg:#f0f0ee}
@media (prefers-color-scheme:dark){:root{--bg:#141517;--fg:#e6e6e3;--muted:#a0a4a8;--card:#1d1f22;--line:#33363a;
--accent:#7fb0ea;--good:#7fd39a;--good-bg:#173323;--warn:#f0c46a;--warn-bg:#3a2e12;--bad:#f28b85;--bad-bg:#3d1c1b;
--mut-bg:#26282b}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.5 -apple-system,"Segoe UI",Roboto,Ubuntu,sans-serif}
main{max-width:1100px;margin:0 auto;padding:16px}
h1{font-size:1.6em;margin:.3em 0 .1em}h2{font-size:1.25em;margin:1.8em 0 .5em;padding-top:.6em;
border-top:1px solid var(--line)}h3{font-size:1.05em;margin:1.2em 0 .4em}
p,li{max-width:75ch}.muted{color:var(--muted)}a{color:var(--accent)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px;margin:14px 0}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
.card .n{font-size:1.7em;font-weight:650;line-height:1.2}.card .l{color:var(--muted);font-size:.92em}
.card.good .n{color:var(--good)}.card.bad .n{color:var(--bad)}.card.warn .n{color:var(--warn)}
.box{border-radius:10px;padding:12px 14px;margin:12px 0;border:1px solid var(--line)}
.box.good{background:var(--good-bg)}.box.warn{background:var(--warn-bg)}.box.bad{background:var(--bad-bg)}
.tw{overflow-x:auto;-webkit-overflow-scrolling:touch;margin:8px 0;border:1px solid var(--line);border-radius:8px;
background:var(--card)}
table{border-collapse:collapse;width:100%;font-size:.93em}
th,td{padding:6px 9px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
th{background:var(--mut-bg);font-weight:600;white-space:nowrap}tr:last-child td{border-bottom:0}
td.num,th.num{text-align:right;white-space:nowrap;font-variant-numeric:tabular-nums}
td.path{word-break:break-all;min-width:16em}
.tag{display:inline-block;padding:1px 7px;border-radius:9px;font-size:.85em;white-space:nowrap}
.tag.good{background:var(--good-bg);color:var(--good)}.tag.warn{background:var(--warn-bg);color:var(--warn)}
.tag.bad{background:var(--bad-bg);color:var(--bad)}.tag.muted{background:var(--mut-bg);color:var(--muted)}
details{margin:8px 0;border:1px solid var(--line);border-radius:8px;background:var(--card)}
summary{cursor:pointer;padding:9px 12px;font-weight:600}details[open] summary{border-bottom:1px solid var(--line)}
details .in{padding:8px 12px}
input.filter{width:100%;max-width:420px;padding:7px 9px;margin:4px 0 6px;border:1px solid var(--line);
border-radius:6px;background:var(--bg);color:var(--fg);font:inherit}
pre{white-space:pre-wrap;word-break:break-all;background:var(--mut-bg);padding:10px;border-radius:8px;
font-size:.85em}
dl.kv{display:grid;grid-template-columns:max-content 1fr;gap:4px 14px;margin:8px 0}dl.kv dt{color:var(--muted)}
dl.kv dd{margin:0;word-break:break-all}
@media (max-width:600px){body{font-size:15px}main{padding:12px}th,td{padding:5px 6px}
dl.kv{grid-template-columns:1fr}dl.kv dd{margin-bottom:6px}}
"""

JS = """
document.querySelectorAll('input.filter').forEach(function(inp){
 inp.addEventListener('input',function(){var q=inp.value.toLocaleLowerCase('__LANG__');
  var t=document.getElementById(inp.getAttribute('data-t'));if(!t)return;
  t.querySelectorAll('tbody tr').forEach(function(r){
   r.style.display=r.textContent.toLocaleLowerCase('__LANG__').indexOf(q)<0?'none':''});});});
"""


def tag(cls: str, text: str) -> str:
    return f'<span class="tag {esc(cls)}">{esc(text)}</span>'


def table(head: list, rows: list, num_cols=(), tid: str | None = None, path_cols=()) -> str:
    """rows: lists of already-escaped HTML cell contents."""
    id_attr = ' id="%s"' % esc(tid) if tid else ""
    out = ['<div class="tw"><table%s><thead><tr>' % id_attr]
    for i, h in enumerate(head):
        out.append('<th class="num">%s</th>' % esc(h) if i in num_cols else "<th>%s</th>" % esc(h))
    out.append("</tr></thead><tbody>")
    for r in rows:
        out.append("<tr>")
        for i, c in enumerate(r):
            cls = "num" if i in num_cols else "path" if i in path_cols else ""
            out.append('<td class="%s">%s</td>' % (cls, c) if cls else "<td>%s</td>" % c)
        out.append("</tr>")
    out.append("</tbody></table></div>")
    return "".join(out)


def card(n: str, label: str, cls: str = "") -> str:
    return f'<div class="card {esc(cls)}"><div class="n">{esc(n)}</div><div class="l">{esc(label)}</div></div>'


def kv(pairs) -> str:
    return '<dl class="kv">' + "".join(f"<dt>{esc(k)}</dt><dd>{v}</dd>" for k, v in pairs) + "</dl>"


class Ids:
    def __init__(self):
        self.n = 0

    def __call__(self, p="t"):
        self.n += 1
        return f"{p}{self.n}"


def _geo_text(src: str) -> str:
    if not src:
        return "?"
    if src.startswith("boot+mft0") or src.startswith("mft0"):
        return L("from the first record of the old $MFT (certain)", "eski $MFT'nin ilk kaydından (kesin)")
    if src.startswith("boot"):
        return L("from the old boot sector (certain)", "eski boot sektöründen (kesin)")
    if src.startswith("indx-weak"):
        return L("from leftover folder indexes (weak evidence)", "klasör dizini kalıntılarından (zayıf kanıt)")
    if src.startswith("indx"):
        n = src.split(":", 1)[1] if ":" in src else "?"
        return L(f"from leftover folder indexes ({n} matches)", f"klasör dizini kalıntılarından ({n} eşleşme)")
    if src in ("range", "sole"):
        return L("no direct evidence, attached to the nearest volume (guess)",
                 "doğrudan kanıt yok, en yakın birime bağlandı (tahmin)")
    return src


def _off(b) -> str:
    return L(f"{fmt_int(b)} bytes ({fmt_bytes(b)})", f"{fmt_int(b)} bayt ({fmt_bytes(b)})") if b not in (None, "") else "?"


def _pl(n, one: str, many: str) -> str:
    """English plural: '1 file' / '2 files' (n may be an int or a formatted number)."""
    return one if str(n) == "1" else many


def _ext_text(e: str) -> str:
    if e == OTHER_EXT:
        return L("(other)", "(diğer)")
    return f".{e}" if e else L("(no extension)", "(uzantısız)")


# --------------------------------------------------------------------------- report

def report(case_dir: str, out_dir: str) -> str:
    lang = get_lang()
    out_dir = os.path.abspath(out_dir)
    case_dir = os.path.abspath(case_dir)
    csv.field_size_limit(1 << 30)
    analysis = _load_json(os.path.join(case_dir, "analysis.json")) or {}
    summary = _load_json(os.path.join(out_dir, "summary.json")) or {}
    vsum = _load_json(os.path.join(out_dir, "validation.summary.json"))
    ksum = _load_json(os.path.join(out_dir, "CARVED.summary.json"))
    meta_dir = None
    for d in (os.path.dirname(case_dir), case_dir):
        if os.path.exists(os.path.join(d, "source_id.txt")) or os.path.exists(os.path.join(d, "map_summary.txt")):
            meta_dir = d
            break
    ident = read_kv(os.path.join(meta_dir, "source_id.txt")) if meta_dir else {}
    map_text = ""
    if meta_dir:
        try:
            with open(os.path.join(meta_dir, "map_summary.txt"), encoding="utf-8", errors="replace") as f:
                map_text = f.read(200_000)
        except OSError:
            pass
    case_name = os.path.basename(meta_dir) if meta_dir else os.path.basename(os.path.dirname(out_dir)) or "disk"

    # ---- named files (streamed)
    named = Named()
    for fn in sorted(os.listdir(out_dir)):
        if fn.startswith("VOL") and fn.endswith(".manifest.csv"):
            t = fn[:-len(".manifest.csv")]
            named.tags.append(t)
            with _open_csv(os.path.join(out_dir, fn)) as f:
                for r in csv.DictReader(f):
                    named.add(t, r)
    for t in summary:
        if t not in named.tags:
            named.tags.append(t)
    want = set()
    for st in named.lists.values():
        want.update(i[0] for i in st.items())

    # ---- carved files (streamed)
    carved = Counter()
    carved_bytes = Counter()
    carved_ext = Counter()
    kpath = os.path.join(out_dir, "CARVED.manifest.csv")
    has_carved = os.path.exists(kpath)
    if has_carved:
        with _open_csv(kpath) as f:
            for r in csv.DictReader(f):
                s = r.get("status") or ""
                carved[s] += 1
                carved_bytes[s] += _int(r.get("size"))
                if s == "KEPT":
                    carved_ext[(r.get("ext") or "").lower().lstrip(".")] += 1

    # ---- validation (streamed)
    valid = None
    vpath = os.path.join(out_dir, "validation.csv")
    if os.path.exists(vpath):
        valid = Valid()
        with _open_csv(vpath) as f:
            for r in csv.DictReader(f):
                valid.add(r, want)

    old_tags = [t for t in named.tags if t.endswith("_old")]
    head_tags = old_tags or named.tags
    head_old = bool(old_tags)

    def tot(status, tags=head_tags, what="status"):
        src = named.status if what == "status" else named.bytes
        return sum(src[t].get(status, 0) for t in tags)

    ok_files = tot("OK")
    ok_bytes = tot("OK", what="bytes")
    problems = sum(tot(s) for s in PROBLEM)
    files_total = sum(sum(c for s, c in named.status[t].items() if s not in NON_FILE) for t in head_tags)
    ids = Ids()
    H = []
    w = H.append
    n_files = lambda n: L(f"{fmt_int(n)} {_pl(n, 'file', 'files')}", f"{fmt_int(n)} dosya")  # noqa: E731
    shown_text = lambda total: (L(f"first {fmt_int(LIST_CAP)}", f"ilk {fmt_int(LIST_CAP)}")  # noqa: E731
                                if total > LIST_CAP else L("all", "tümü"))

    # ---- header + headline
    w(L(f"<h1>Data recovery report: {esc(case_name)}</h1>", f"<h1>Veri kurtarma raporu: {esc(case_name)}</h1>"))
    created = esc(time.strftime(L("%Y-%m-%d %H:%M", "%d.%m.%Y %H:%M")))
    w(L(f'<p class="muted">Created: {created} · Output folder: <code>{esc(out_dir)}</code></p>',
        f'<p class="muted">Oluşturulma: {created} · Çıktı klasörü: <code>{esc(out_dir)}</code></p>'))
    unverified = analysis.get("overwrite_map") == "unverified"
    if unverified:
        reasons = esc("; ".join(analysis.get("unverified_reasons") or [L("unknown", "bilinmiyor")]))
        w(L('<div class="box bad"><b>WARNING: The overwrite check could not be done.</b> The usage map of the new '
            'file system could not be read; some files that look "good" may have been overwritten (status: '
            'UNVERIFIED). Reasons: ',
            '<div class="box bad"><b>UYARI: Üzerine yazılma kontrolü yapılamadı.</b> Yeni dosya sisteminin doluluk '
            'haritası okunamadı; "sağlam" görünen dosyaların bir kısmının üstüne yazılmış olabilir (durum: '
            'UNVERIFIED). Nedenler: ') + reasons + "</div>")
    w('<div class="cards">')
    w(card(fmt_int(ok_files), L("good files recovered with their names and folders",
                                "adıyla ve klasörüyle kurtarılan sağlam dosya"), "good"))
    w(card(fmt_bytes(ok_bytes) or "0 B", L("total size of the good files", "sağlam dosyaların toplam boyutu"), "good"))
    if has_carved:
        w(card(fmt_int(carved.get("KEPT", 0)), L("extra files found by content (carved) and kept",
                                                 "içerikten kazınıp saklanan ek dosya"), ""))
    w(card(fmt_int(problems), L("files with problems (overwritten, suspect, incomplete ...)",
                                "sorunlu dosya (üzerine yazılmış, şüpheli, eksik ...)"), "warn" if problems else ""))
    if valid is not None:
        bad = valid.by_check.get("corrupt", 0) + valid.by_check.get("truncated", 0)
        w(card(fmt_int(bad), L("files found damaged or cut short by the check",
                               "denetimde bozuk ya da kesik çıkan dosya"), "bad" if bad else "good"))
    w("</div>")
    if head_old:
        w(L(f'<p>These numbers are for <b>{fmt_int(files_total)}</b> {_pl(files_total, "file", "files")} in total '
            f'on the old (pre-format) volumes. ',
            f'<p>Bu sayılar eski (formattan önceki) birimlerde toplam <b>{fmt_int(files_total)}</b> dosya içindir. '))
    else:
        w(L(f'<p>These numbers are for <b>{fmt_int(files_total)}</b> {_pl(files_total, "file", "files")} in total '
            f'on all volumes. ',
            f'<p>Bu sayılar tüm birimlerde toplam <b>{fmt_int(files_total)}</b> dosya içindir. '))
    if head_old and len(old_tags) < len(named.tags):
        cur = [t for t in named.tags if t not in old_tags]
        n_cur = sum(sum(c for s, c in named.status[t].items() if s not in NON_FILE) for t in cur)
        w(L(f'{fmt_int(n_cur)} {_pl(n_cur, "file", "files")} from the current (new) system '
            f'{_pl(n_cur, "was", "were")} also written ({esc(", ".join(cur))}); these are files created after the '
            'format. ',
            f'Ayrıca şimdiki (yeni) sistemden {fmt_int(n_cur)} dosya yazıldı ({esc(", ".join(cur))}); bunlar '
            'formattan sonra oluşan dosyalardır. '))
    w("</p>")

    # ---- disk identity
    if ident or map_text:
        w(L("<h2>Disk identity and image</h2>", "<h2>Disk kimliği ve imaj</h2>"))
        pairs = []
        for k, label in ID_FIELDS:
            if ident.get(k):
                v = ident[k]
                if k == "size" and v.isdigit():
                    v = L(f"{fmt_bytes(int(v))} ({fmt_int(v)} bytes)", f"{fmt_bytes(int(v))} ({fmt_int(v)} bayt)")
                elif k in ("logical_sector", "physical_sector") and v.isdigit():
                    v = L(f"{v} bytes", f"{v} bayt")
                pairs.append((L(*label), esc(v)))
        if pairs:
            w(kv(pairs))
        mp = parse_map_summary(map_text) if map_text else {}
        resc = mp.get("rescued")
        pm = re.search(r"pct rescued:\s*([\d.]+)%", map_text)
        if resc and not resc[2] and pm:
            resc = mp["rescued"] = (resc[0], resc[1], pm.group(1))
        errs = [mp[k][0] for k in ("non-tried", "non-trimmed", "non-scraped", "bad-sector") if k in mp]
        complete = (resc and resc[2] and float(resc[2]) >= 100) or (
            errs and all(re.match(r"0(\.0+)?\s*B$", e) for e in errs))
        if ident.get("image_b3") or complete:
            w(L('<div class="box good"><b>Image complete:</b> every sector of the disk was read; all later work was '
                'done on the image, and nothing was written to the original disk.</div>',
                '<div class="box good"><b>İmaj tam:</b> diskin bütün sektörleri okundu; bundan sonraki bütün işler '
                'imaj üzerinde yapıldı, orijinal diske yazılmadı.</div>'))
        elif resc:
            bad = mp.get("bad-sector") or mp.get("bad areas")
            got, pct, lost = esc(resc[0]), esc(_pct_text(resc[2] or "?")), esc(bad[0] if bad else "?")
            w(L(f'<div class="box warn"><b>Part of the disk could not be read.</b> Read: {got} ({pct}). '
                f'Unreadable: {lost}. Files lying in the unreadable area may be incomplete or filled with zeros.'
                '</div>',
                f'<div class="box warn"><b>Diskin bir kısmı okunamadı.</b> Okunan: {got} ({pct}). '
                f'Okunamayan: {lost}. Okunamayan alana düşen dosyalar eksik ya da sıfırlarla dolu olabilir.</div>'))
        elif ident and not ident.get("finished"):
            w(L('<div class="box warn">There is no record that imaging finished (the finished line is missing).'
                '</div>',
                '<div class="box warn">İmaj alma işleminin bittiğine dair kayıt yok (finished satırı eksik).</div>'))
        if mp:
            rows = [[esc(map_name(k)), esc(v[0]), esc(v[1] or ""), esc(_pct_text(v[2]) if v[2] else "")]
                    for k, v in mp.items()]
            w(table(["ddrescue", L("amount", "miktar"), L("areas", "alan sayısı"), L("share", "oran")], rows,
                    num_cols=(1, 2, 3)))
        if map_text:
            w(f"<details><summary>map_summary.txt ({L('raw', 'ham')})</summary><div class=in>"
              f"<pre>{esc(map_text)}</pre></div></details>")

    # ---- what was found
    w(L("<h2>What was found on the disk</h2>", "<h2>Diskte ne bulundu</h2>"))
    if not analysis:
        w(L('<p class="muted">analysis.json not found; this section is empty.</p>',
            '<p class="muted">analysis.json bulunamadı; bu bölüm boş.</p>'))
    else:
        parts = analysis.get("partitions") or []
        size_t, sec = esc(_off(analysis.get('image_size'))), esc(analysis.get('sector_size', '?'))
        w(L(f"<p>Image size: {size_t} · sector: {sec} bytes · {len(parts)} "
            f"{_pl(len(parts), 'partition', 'partitions')} in the partition table.</p>",
            f"<p>İmaj boyutu: {size_t} · sektör: {sec} bayt · bölüm tablosunda {len(parts)} bölüm.</p>"))
        if parts:
            rows = [[esc(p.get("index")), esc((p.get("scheme") or "").upper()), esc(p.get("type")),
                     esc(_off(p.get("start"))), esc(fmt_bytes(p.get("size")))] for p in parts]
            w(table(["#", L("table", "tablo"), L("type", "tür"), L("start", "başlangıç"), L("size", "boyut")], rows,
                    num_cols=(4,)))
        vols = analysis.get("volumes") or []
        rows = []
        for v in vols:
            role = (L("current (new format)", "şimdiki (yeni format)") if v.get("role") != "old"
                    else L("old (recovered)", "eski (kurtarılan)"))
            tagname = f"VOL{v.get('id')}_{'old' if v.get('role') == 'old' else 'current'}"
            st = summary.get(tagname, {})
            extra = []
            if st.get("dirs_named_from_indx"):
                n = fmt_int(st['dirs_named_from_indx'])
                extra.append(L(f"{n} folder names from INDX", f"{n} klasör adı INDX'ten"))
            if st.get("dirs_unnamed"):
                n = fmt_int(st['dirs_unnamed'])
                extra.append(L(f"{n} folders without a name", f"{n} klasör adsız"))
            if st.get("skipped_deleted"):
                n = fmt_int(st['skipped_deleted'])
                extra.append(L(f"{n} deleted records skipped", f"{n} silinmiş kayıt atlandı"))
            if v.get("unconfirmed_records"):
                n = fmt_int(v['unconfirmed_records'])
                extra.append(L(f"{n} records with unconfirmed geometry", f"{n} kayıt geometrisi doğrulanmamış"))
            cs = _int(v.get("cluster_size"))
            cs_txt = f"{cs // 1024} KiB" if cs >= 1024 and cs % 1024 == 0 else L(f"{cs} bytes", f"{cs} bayt")
            rows.append([esc(tagname), esc(role), esc(_off(v.get("start"))), esc(cs_txt),
                         esc(fmt_bytes(v.get("size"))), esc(fmt_int(v.get("records", st.get("records", "")))),
                         esc(_geo_text(v.get("geometry_source", "")) if v.get("role") == "old"
                             else L("boot sector", "boot sektörü")),
                         esc(len(v.get("fragments") or []) or ""), esc("; ".join(extra))])
        if rows:
            w(table([L("volume", "birim"), L("role", "rol"), L("start", "başlangıç"), L("cluster", "küme"),
                     L("size", "boyut"), L("MFT records", "MFT kaydı"), L("geometry from", "geometri nereden"),
                     L("MFT fragments", "MFT parçası"), L("note", "not")], rows, num_cols=(3, 4, 5, 7)))
        old = [v for v in vols if v.get("role") == "old"]
        cur = [v for v in vols if v.get("role") != "old"]
        if old:
            same = any(o.get("start") == c.get("start") for o in old for c in cur)
            n_old = f"{len(old)} old {_pl(len(old), 'volume', 'volumes')}"
            if same:
                w(L(f"<p>{n_old} found. The old volume starts at the same place as the new partition "
                    "(the partition was not deleted and re-created, only formatted). </p>",
                    f"<p>{len(old)} eski birim bulundu. Eski birim yeni bölümle aynı yerden başlıyor (bölüm silinip "
                    "yeniden oluşturulmamış, sadece formatlanmış). </p>"))
            else:
                w(L(f"<p>{n_old} found. The old volume starts at a different place than the new "
                    "partition (the partitions were re-created). </p>",
                    f"<p>{len(old)} eski birim bulundu. Eski birim yeni bölümden farklı bir yerden başlıyor "
                    "(bölümler yeniden oluşturulmuş). </p>"))
        else:
            w(L('<div class="box warn">No old volume was found.</div>',
                '<div class="box warn">Eski birim bulunamadı.</div>'))
        if analysis.get("overwrite_map") == "ok":
            used = esc(fmt_bytes(analysis.get("new_allocated_bytes")))
            freed = esc(fmt_bytes(analysis.get("new_freed_bytes")))
            w(L(f'<div class="box good"><b>Overwrite map verified:</b> the space the new system uses ({used}) and the '
                f'space it wrote and deleted ({freed}) were read; every file was compared with these areas.</div>',
                f'<div class="box good"><b>Üzerine yazılma haritası doğrulandı:</b> yeni sistemin kullandığı alan '
                f'({used}) ve yazıp sildiği alan ({freed}) okundu; her dosya bu alanlarla karşılaştırıldı.</div>'))
        elif unverified:
            w(L('<div class="box bad"><b>Overwrite map could not be verified</b> (see the warning above).</div>',
                '<div class="box bad"><b>Üzerine yazılma haritası doğrulanamadı</b> (yukarıdaki uyarıya bakın).</div>'))
        if analysis.get("duplicate_records"):
            n = fmt_int(analysis['duplicate_records'])
            w(L(f"<p>{n} record {_pl(n, 'number was', 'numbers were')} found in two places; the rejected ones are in "
                "<code>VOLn_*.duplicates.csv</code>.</p>",
                f"<p>{n} kayıt numarası iki yerde bulundu; elenenler "
                "<code>VOLn_*.duplicates.csv</code> dosyasında.</p>"))
        if analysis.get("unassigned_records"):
            n = fmt_int(analysis['unassigned_records'])
            w(L(f"<p class=muted>{n} {_pl(n, 'record', 'records')} could not be assigned to any volume.</p>",
                f"<p class=muted>{n} kayıt hiçbir birime atanamadı.</p>"))

    # ---- status breakdown
    w(L("<h2>Files by status</h2>", "<h2>Durumlara göre dosyalar</h2>"))
    w(L("<p>Each file got a status during recovery. The last column explains what each status means.</p>",
        "<p>Her dosya için kurtarma sırasında bir durum belirlendi. Durumların anlamı tablonun son sütununda.</p>"))
    tags = named.tags
    present = [s for s in STATUS_ORDER if any(named.status[t].get(s) for t in tags)]
    present += sorted({s for t in tags for s in named.status[t]} - set(present))
    rows = []
    for s in present:
        lab, expl, cls = status_info(s)
        cells = [tag(cls, lab) + f" <code>{esc(s)}</code>"]
        cells += [esc(fmt_int(named.status[t].get(s, 0))) for t in tags]
        cells.append(esc(fmt_bytes(sum(named.bytes[t].get(s, 0) for t in tags))) if s not in NON_FILE else "")
        cells.append(esc(expl))
        rows.append(cells)
    if rows:
        w(table([L("status", "durum")] + tags + [L("size", "boyut"), L("meaning", "anlamı")], rows,
                num_cols=tuple(range(1, len(tags) + 2))))
    else:
        w(L('<p class="muted">No manifest found.</p>', '<p class="muted">Manifest bulunamadı.</p>'))
    sp = [(k, v) for k, v in named.special.items() if k[0] == head_old or not head_old]
    if sp:
        w("<p>" + " · ".join(L(f"{n_files(v)} under <code>{esc(k[1])}</code>",
                               f"<code>{esc(k[1])}</code> altında {fmt_int(v)} dosya") for k, v in sorted(sp)) + "</p>")
    gu = named.notes.get((True, "geometry_unconfirmed"), 0)
    if gu:
        w(L(f'<p class="muted">For {n_files(gu)} the volume geometry could not be confirmed by direct evidence '
            '(note: geometry_unconfirmed); their content is still most likely right, open them and check.</p>',
            f'<p class="muted">{fmt_int(gu)} dosyanın birim geometrisi doğrudan kanıtla doğrulanamadı '
            '(not: geometry_unconfirmed); içerikleri yine de büyük olasılıkla doğru, açıp kontrol edin.</p>'))

    # ---- validation
    w(L("<h2>Content check</h2>", "<h2>İçerik denetimi</h2>"))
    if valid is None:
        w(L('<p class="muted">No check was done (validation.csv missing). Run: '
            '<code>python3 -m ntfsrecon validate OUTPUT</code></p>',
            '<p class="muted">Denetim yapılmamış (validation.csv yok). Çalıştırın: '
            '<code>python3 -m ntfsrecon validate ÇIKTI</code></p>'))
    else:
        w(L(f"<p>Each of the {n_files(valid.files)} written was read from start to end and its inner structure "
            "was checked for its type (JPEG, PNG, PDF, ZIP/Office, MP3, MP4 ...). The check is cautious: it does not "
            "call a file \"damaged\" unless it is sure.</p>",
            f"<p>Yazılan {fmt_int(valid.files)} dosyanın her biri türüne göre (JPEG, PNG, PDF, ZIP/Office, "
            "MP3, MP4 ...) baştan sona okunup iç yapısı denetlendi. Denetim temkinlidir: emin olmadığı dosyaya "
            "\"bozuk\" demez.</p>"))
        rows = []
        for c in CHECK_ORDER:
            lab, expl, cls = check_info(c)
            extra = ""
            if c == "unsupported" and valid.unrec:
                n = fmt_int(valid.unrec)
                extra = L(f" {n} of them {_pl(n, 'has', 'have')} a type signature, but the inner structure was not recognized "
                          "(e.g. unexpected data after the JPEG header); the checker did not call them damaged.",
                          f" Bunların {n} tanesinde tür imzası var ama iç yapı tanınmadı "
                          "(ör. JPEG başlığından sonrası beklenmedik); denetleyici bunlara bozuk demedi.")
            rows.append([tag(cls, lab), esc(fmt_int(valid.by_check.get(c, 0))), esc(expl + extra)])
        w(table([L("result", "sonuç"), L("files", "dosya"), L("meaning", "anlamı")], rows, num_cols=(1,)))
        mss = [s for s in STATUS_ORDER + ["KEPT"] if s in valid.cross] + sorted(
            set(valid.cross) - set(STATUS_ORDER) - {"KEPT"})
        rows = []
        for ms in mss:
            lab = L("carved (KEPT)", "kazınan (KEPT)") if ms == "KEPT" else f"{status_info(ms)[0]} ({ms})"
            row = [esc(lab)] + [esc(fmt_int(valid.cross[ms].get(c, 0))) for c in CHECK_ORDER]
            rows.append(row)
        w(L("<h3>Recovery status × check result</h3>", "<h3>Kurtarma durumu × denetim sonucu</h3>"))
        w(table([L("recovery status", "kurtarma durumu")] + [check_info(c)[0] for c in CHECK_ORDER], rows,
                num_cols=tuple(range(1, len(CHECK_ORDER) + 1))))
        okc = valid.cross.get("OK", {})
        if okc.get("corrupt") or okc.get("truncated"):
            n = fmt_int(okc.get("corrupt", 0) + okc.get("truncated", 0))
            w(L(f'<div class="box warn">{n} {_pl(n, "file", "files")} with the status "Good" turned out damaged or '
                'cut short in the content check. This usually means the file was already damaged before the format, or the new system '
                'wrote over it without leaving a trace; see the list below.</div>',
                f'<div class="box warn">"Sağlam" durumundaki {n} dosya içerik denetiminde bozuk ya da kesik çıktı. '
                'Bu genelde dosyanın formattan önce de bozuk olduğunu ya da yeni sistemin iz bırakmadan yazdığını '
                'gösterir; aşağıdaki listeye bakın.</div>'))
        if vsum and vsum.get("external"):
            tools = esc(", ".join(vsum["external"]))
            n = fmt_int(valid.ext_opinion.get("error", 0))
            w(L(f'<p class="muted">Second-opinion tools: {tools}. The second opinion reported an error for {n} '
                f'{_pl(n, "file", "files")} (details in the detail column of validation.csv).</p>',
                f'<p class="muted">İkinci görüş araçları: {tools}. {n} dosyada ikinci görüş hata verdi '
                '(ayrıntı validation.csv detail sütununda).</p>'))

    # ---- by type
    w(L("<h2>By file type</h2>", "<h2>Dosya türlerine göre</h2>"))
    exts = sorted(((k[1], v) for k, v in named.ext.items() if k[0] == head_old or not head_old),
                  key=lambda kv: -kv[1][0])[:30]
    if exts:
        rows = []
        for e, (n, b, okn, okb) in exts:
            vc = Counter()
            if valid is not None:
                vc = valid.ext.get(("named", e), Counter())
            vn = sum(vc.values())
            rows.append([esc(_ext_text(e)), esc(fmt_int(n)),
                         esc(fmt_bytes(b)), esc(fmt_pct(okn, n)),
                         esc(fmt_pct(vc.get("ok", 0), vn)) if valid is not None else "—",
                         esc(fmt_int(vc.get("corrupt", 0) + vc.get("truncated", 0))) if valid is not None else "—"])
        w(table([L("type", "tür"), L("files", "dosya"), L("size", "boyut"), L("status Good", "durumu Sağlam"),
                 L("intact in check", "denetimde sağlam"), L("damaged/cut", "bozuk/kesik")], rows,
                num_cols=(1, 2, 3, 4, 5)))
        w(L('<p class="muted">"intact in check" is the share of files whose inner structure was verified from start '
            'to end; for types that cannot be checked (e.g. fonts, databases) it looks low, which does not mean they '
            'are damaged.</p>',
            '<p class="muted">"denetimde sağlam" oranı, iç yapısı baştan sona doğrulanan dosyaların oranıdır; '
            'denetlenemeyen türlerde (ör. yazı tipi, veritabanı) düşük görünür, bu bozuk demek değildir.</p>'))
    if has_carved and carved_ext:
        rows = [[esc(_ext_text(e)), esc(fmt_int(n))] for e, n in carved_ext.most_common(20)]
        w(L("<h3>Carved files (by type)</h3>", "<h3>Kazınan dosyalar (türlere göre)</h3>"))
        w(table([L("type", "tür"), L("files", "dosya")], rows, num_cols=(1,)))

    # ---- folders
    w(L("<h2>Folders with the most good files recovered</h2>",
        "<h2>En çok sağlam dosya kurtarılan klasörler</h2>"))
    for d, title, cap in ((1, L("Top-level folders", "Üst klasörler"), 20), (2, L("Subfolders", "Alt klasörler"), 30)):
        items = sorted(((k, v) for k, v in named.folders[d].items() if k[0].endswith("_old") == head_old
                        or not head_old), key=lambda kv: -kv[1][0])[:cap]
        if items:
            w(f"<h3>{title}</h3>")
            rows = [[esc(f"{k[0]}/{k[1]}"), esc(fmt_int(v[0])), esc(fmt_bytes(v[1]))] for k, v in items]
            w(table([L("folder", "klasör"), L("good files", "sağlam dosya"), L("size", "boyut")], rows,
                    num_cols=(1, 2), path_cols=(0,)))
    if named.folders_pruned:
        w(L('<p class="muted">There were too many folders, so the smallest ones were left out of the count.</p>',
            '<p class="muted">Klasör sayısı çok fazla olduğu için en küçük klasörler sayımdan çıkarıldı.</p>'))

    # ---- carved
    if has_carved:
        w(L("<h2>Carved files (CARVED)</h2>", "<h2>Kazınan dosyalar (CARVED)</h2>"))
        w(L("<p>Files whose record is completely lost were found by their content signatures (with PhotoRec). "
            "Their names and folders are unknown; they are sorted into folders by type.</p>",
            "<p>Dosya kaydı tamamen kaybolmuş dosyalar, içerik imzalarından (PhotoRec ile) bulundu. Adları ve "
            "klasörleri bilinmez; türlerine göre klasörlenmiştir.</p>"))
        rows = []
        for s in ["KEPT", "DUP_NAMED", "DUP_HASH", "NEW_FS", "ERROR"] + sorted(set(carved) - set(CARVE_INFO)):
            if carved.get(s):
                lab, expl = carve_info(s)
                rows.append([esc(f"{lab} ({s})"), esc(fmt_int(carved[s])), esc(fmt_bytes(carved_bytes[s])),
                             esc(expl)])
        w(table([L("status", "durum"), L("files", "dosya"), L("size", "boyut"), L("meaning", "anlamı")], rows,
                num_cols=(1, 2)))
        if ksum:
            w("<details><summary>CARVED.summary.json</summary><div class=in><pre>"
              + esc(json.dumps(ksum, indent=1, ensure_ascii=False)[:20000]) + "</pre></div></details>")

    # ---- personal files
    ssum = _load_json(os.path.join(out_dir, "SELECTED", "summary.json"))
    if ssum:
        w(L("<h2>Your files in one place (SELECTED)</h2>", "<h2>Kişisel dosyalar tek yerde (SELECTED)</h2>"))
        w(L("<p>Photos, videos, sound and documents that passed the check, without Windows/program files, tiny "
            "icons or copies of the same file, sorted by year. They are links to the recovered files: no extra "
            "space. <b>Back up this folder first.</b> Where each one came from: <code>SELECTED/LIST.csv</code>.</p>",
            "<p>Denetimden sağlam geçen fotoğraf, video, ses ve belgeler; Windows/program dosyaları, küçük simgeler "
            "ve aynı dosyanın kopyaları olmadan, yıllara göre. Kurtarılan dosyalara bağlantıdır, fazladan yer "
            "kaplamaz. <b>Önce bu klasörü yedekleyin.</b> Her birinin nereden geldiği: "
            "<code>SELECTED/LIST.csv</code>.</p>"))
        rows = [[esc(lab), esc(fmt_int(ssum.get(k, 0)))] for k, lab in (
            ("Photos", L("photos", "fotoğraf")),
            ("Photos_Camera", L("  of them taken with a phone/camera (Camera)", "  telefon/kamerayla çekilen (Camera)")),
            ("Video", L("videos", "video")),
            ("Video_Camera", L("  of them recorded with a phone/camera (Camera)", "  telefon/kamerayla çekilen (Camera)")),
            ("Audio", L("sound", "ses")),
            ("Documents", L("documents", "belge")),
            ("duplicates_skipped", L("copies of the same file left out", "atlanan aynı dosya kopyası")),
            ("junk", L("left out: in system/program folders", "alınmadı: sistem/program klasöründe")),
            ("small", L("left out: too small (icons, program sounds)", "alınmadı: çok küçük (simge, program sesi)")),
            ("not_ok", L("left out: damaged or not checkable", "alınmadı: bozuk ya da denetlenemedi")))]
        w(table([L("what", "ne"), L("files", "dosya")], rows, num_cols=(1,)))

    # ---- repaired videos
    vsum = _load_json(os.path.join(out_dir, "VIDEO_REPAIR", "summary.json"))
    if vsum and vsum.get("moovless"):
        w(L("<h2>Repaired videos (VIDEO_REPAIR)</h2>", "<h2>Onarılan videolar (VIDEO_REPAIR)</h2>"))
        w(L("<p>Videos whose index (<code>moov</code>) was missing, so they would not play. Their index was found "
            "elsewhere on the disk and checked against every video frame. The originals are unchanged; the "
            "repaired copies are in <code>VIDEO_REPAIR</code>, named with the recording date. Details: "
            "<code>VIDEO_REPAIR.csv</code>.</p>",
            "<p>İndeksi (<code>moov</code>) eksik olduğu için oynatılamayan videolar. İndeksleri diskin başka bir "
            "yerinde bulundu ve her video karesiyle karşılaştırıldı. Asılları değişmedi; onarılan kopyalar "
            "<code>VIDEO_REPAIR</code> klasöründe, adlarında çekim tarihi var. Ayrıntı: "
            "<code>VIDEO_REPAIR.csv</code>.</p>"))
        rows = [[esc(lab), esc(fmt_int(vsum.get(k, 0)))] for k, lab in (
            ("moovless", L("videos without an index", "indeksi eksik video")),
            ("DUPLICATE", L("an intact copy was already recovered (nothing to repair)",
                            "sağlam kopyası zaten kurtarılmış (onarmaya gerek yok)")),
            ("REASSEMBLED", L("put together from its pieces, every frame checked",
                              "parçalarından birleştirildi, her kare kontrol edildi")),
            ("VERIFIED", L("repaired, every frame checked", "onarıldı, her kare kontrol edildi")),
            ("PARTIAL", L("repaired, but the file is cut short", "onarıldı ama dosya kesik")),
            ("SUSPECT", L("an index fits by size but not every frame: look at it", "boyutu uyan indeks var ama "
                          "her kare tutmadı: bakılmalı")),
            ("no_match", L("no index found", "indeksi bulunamadı")))]
        w(table([L("result", "sonuç"), L("videos", "video")], rows, num_cols=(1,)))

    # ---- problem lists
    search = esc(L("Search the list...", "Listede ara..."))
    w(L("<h2>Lists of files with problems</h2>", "<h2>Sorunlu dosya listeleri</h2>"))
    w(L(f"<p>Each list shows the {fmt_int(LIST_CAP)} largest files. Full list: "
        "<code>VOLn_old.manifest.csv</code> (status column).</p>",
        f"<p>Her liste en büyük {fmt_int(LIST_CAP)} dosyayı gösterir. Tam liste: "
        "<code>VOLn_old.manifest.csv</code> (status sütunu).</p>"))
    any_list = False
    for s in PROBLEM + ["ENCRYPTED"]:
        lst = named.lists[s]
        if not lst.total:
            continue
        any_list = True
        lab, expl, cls = status_info(s)
        tid = ids()
        rows = []
        for path, size, notes, mt in lst.items():
            vc = valid.lookup.get(path) if valid is not None else None
            vcell = ""
            if vc and vc[0] in CHECK_INFO:
                clab, _cexpl, ccls = check_info(vc[0])
                vcell = tag(ccls, clab)
            rows.append([esc(path), esc(fmt_bytes(size)), esc(mt[:10]), vcell, esc(notes)])
        w(f"<details><summary>{tag(cls, lab)} {esc(s)}: {n_files(lst.total)} ({shown_text(lst.total)})</summary>"
          f"<div class=in><p class=muted>{esc(expl)}</p>"
          f'<input class="filter" type="search" placeholder="{search}" data-t="{tid}">'
          + table([L("file", "dosya"), L("size", "boyut"), L("modified", "değiştirilme"), L("check", "denetim"),
                   L("notes", "notlar")], rows, num_cols=(1,), tid=tid, path_cols=(0,)) + "</div></details>")
    if not any_list:
        w(L('<div class="box good">No files with problems.</div>', '<div class="box good">Sorunlu dosya yok.</div>'))
    if valid is not None:
        w(L("<h3>Files with problems in the content check</h3>",
            "<h3>İçerik denetiminde sorun çıkan dosyalar</h3>"))
        w(L(f"<p>Each list shows the {fmt_int(LIST_CAP)} largest files. Full list: <code>validation.csv</code> "
            "(check column).</p>",
            f"<p>Her liste en büyük {fmt_int(LIST_CAP)} dosyayı gösterir. Tam liste: <code>validation.csv</code> "
            "(check sütunu).</p>"))
        anyf = False
        for c in ("corrupt", "truncated", "missing"):
            lst = valid.fail[c]
            if not lst.total:
                continue
            anyf = True
            lab, expl, cls = check_info(c)
            tid = ids()
            rows = [[esc(p), esc(fmt_bytes(sz)), esc(L("carved", "kazınan") if src == "carved" else ms), esc(d)]
                    for p, sz, ms, d, src in lst.items()]
            w(f"<details><summary>{tag(cls, lab)}: {n_files(lst.total)} ({shown_text(lst.total)})</summary>"
              f"<div class=in><p class=muted>{esc(expl)}</p>"
              f'<input class="filter" type="search" placeholder="{search}" data-t="{tid}">'
              + table([L("file", "dosya"), L("size", "boyut"), L("recovery status", "kurtarma durumu"),
                       L("details", "ayrıntı")], rows, num_cols=(1,), tid=tid, path_cols=(0,)) + "</div></details>")
        if not anyf:
            w(L('<div class="box good">The content check found no damaged, cut-short or missing files.</div>',
                '<div class="box good">İçerik denetiminde bozuk, kesik ya da eksik dosya çıkmadı.</div>'))

    # ---- what next
    w(L("<h2>What to do now?</h2><ol>", "<h2>Şimdi ne yapmalı?</h2><ol>"))
    kaz = ", <code>CARVED</code>" if has_carved else ""
    w(L(f"<li><b>Make a backup first.</b> Copy the recovered folders (<code>VOLn_old</code>{kaz}) to a second disk. "
        "Do not use the original disk and do not plug it into Windows; keep it on the shelf.</li>",
        f"<li><b>Önce yedekleyin.</b> Kurtarılan klasörleri (<code>VOLn_old</code>{kaz}) ikinci bir diske "
        "kopyalayın. Orijinal diski kullanmayın, Windows'a takmayın; rafta saklayın.</li>"))
    w(L(f"<li><b>Good files</b> ({n_files(ok_files)}) are under <code>VOLn_old/</code>, with their original "
        "folder names and dates. You can use them right away.</li>",
        f"<li><b>Sağlam dosyalar</b> ({fmt_int(ok_files)} dosya) <code>VOLn_old/</code> altında, orijinal klasör "
        "adları ve tarihleriyle duruyor. Bunları doğrudan kullanabilirsiniz.</li>"))
    if tot("SUSPECT") or tot("BAD_SIGNATURE") or tot("UNVERIFIED"):
        n_s, n_b, n_u = fmt_int(tot('SUSPECT')), fmt_int(tot('BAD_SIGNATURE')), fmt_int(tot('UNVERIFIED'))
        w(L(f"<li>Open the <b>suspect ({n_s}), signature-mismatch ({n_b})"
            + (f" and not verified ({n_u})" if tot("UNVERIFIED") else "")
            + " files</b> one by one and check them. If a file opens and its content is right, it is fine. If it "
            "does not open, "
            + ("a good copy of the same file may be in the CARVED folder (search by type and size)."
               if has_carved else "a good copy may be among the carving (PhotoRec) results.") + "</li>",
            f"<li><b>Şüpheli ({n_s}), imzası tutmayan ({n_b})"
            + (f" ve doğrulanamayan ({n_u})" if tot("UNVERIFIED") else "")
            + " dosyaları</b> tek tek açıp kontrol edin. Açılıyor ve içerik doğruysa sorun yok. Açılmıyorsa "
            + ("aynı dosyanın sağlam bir kopyası CARVED klasöründe olabilir (tür ve boyuta göre arayın)."
               if has_carved else "kazıma (PhotoRec) sonuçlarında sağlam bir kopyası olabilir.") + "</li>"))
    if tot("PARTIAL") or tot("OVERWRITTEN"):
        n_p, n_o = fmt_int(tot('PARTIAL')), fmt_int(tot('OVERWRITTEN'))
        w(L(f"<li><b>Overwritten files</b> (partly {n_p}, fully {n_o}): their names and dates are right, but most "
            "of their content is lost. Photos and videos may open partly; documents usually do not open.</li>",
            f"<li><b>Üzerine yazılmış dosyalar</b> (kısmen {n_p}, tamamen {n_o}): adları ve tarihleri doğru ama "
            "içerikleri büyük ölçüde kayıp. Fotoğraf ve videolar kısmen açılabilir; belgeler genelde açılmaz.</li>"))
    if tot("ZEROED"):
        n = fmt_int(tot('ZEROED'))
        w(L(f"<li><b>Files with wiped content</b> ({n}): the area holding their data is all zeros. The disk wiped "
            "this area during the format (SSD/TRIM or full format); their content cannot come back. Files that "
            "were only partly zeroed were counted as 'Suspect'.</li>",
            f"<li><b>İçeriği silinmiş dosyalar</b> ({n}): verilerinin durduğu alan tamamen sıfır. Disk format "
            "sırasında bu alanı silmiş (SSD/TRIM ya da tam format); içerikleri geri gelmez. Kısmen sıfırlanmış "
            "olanlar 'Şüpheli' sayıldı.</li>"))
    if tot("INCOMPLETE"):
        n = fmt_int(tot('INCOMPLETE'))
        w(L(f"<li><b>Incomplete files</b> ({n}): their exact place on the disk is unknown; they are usually empty "
            "or half missing.</li>",
            f"<li><b>Eksik dosyalar</b> ({n}): disk üzerindeki yerleri tam bilinmiyor; genelde boş ya da "
            "yarımdır.</li>"))
    if any(k[1] == "$ORPHANS" for k in named.special):
        w(L("<li><b>The <code>$ORPHANS</code> folder:</b> files and folders whose parent folder could not be found "
            "(orphans). Their names and contents are mostly fine; only the folder they were in is unknown. Names "
            "like <code>$DIR_123</code> are the record number of a lost folder whose name could not be found.</li>",
            "<li><b><code>$ORPHANS</code> klasörü:</b> üst klasörü bulunamayan (yetim) dosya ve klasörler. "
            "Adları ve içerikleri çoğunlukla sağlamdır; sadece hangi klasörde durdukları bilinmiyor. "
            "<code>$DIR_123</code> gibi adlar, adı bulunamayan kayıp klasörün kayıt numarasıdır.</li>"))
    if any(k[1] == "$DELETED" for k in named.special):
        w(L("<li><b>The <code>$DELETED</code> folder:</b> files that were already deleted before the format. Their "
            "content may have been overwritten by other files later.</li>",
            "<li><b><code>$DELETED</code> klasörü:</b> formattan önce zaten silinmiş dosyalar. İçerikleri sonradan "
            "başka dosyalarla ezilmiş olabilir.</li>"))
    if any(k[1] == "$LONGPATH" for k in named.special):
        w(L("<li><b>The <code>$LONGPATH</code> folder:</b> files whose path was too long, written here with a "
            "shortened name; the real path is in the orig_path column of the manifest.</li>",
            "<li><b><code>$LONGPATH</code> klasörü:</b> yolu çok uzun olduğu için buraya kısaltılarak yazılan "
            "dosyalar; asıl yol manifest'in orig_path sütununda.</li>"))
    if has_carved:
        w(L("<li><b>The <code>CARVED</code> folder:</b> files whose record is completely lost, found by their "
            "content. They have no names or folders and are sorted by type. Copies of files recovered by name "
            "were removed.</li>",
            "<li><b><code>CARVED</code> klasörü:</b> kaydı tamamen kaybolmuş dosyalar, içeriklerinden bulundu. "
            "Adları ve klasörleri yok, türlerine göre ayrılmış. Adıyla kurtarılanların aynısı olanlar "
            "ayıklandı.</li>"))
    if valid is not None and (valid.by_check.get("corrupt") or valid.by_check.get("truncated")):
        w(L("<li><b>Files found damaged or cut short by the check</b> will most likely not open. Still try to open "
            "the important ones; photos and videos may show partly.</li>",
            "<li><b>Denetimde bozuk/kesik çıkan dosyalar</b> büyük olasılıkla açılmaz. Önemli olanları yine de "
            "açmayı deneyin; fotoğraf ve videolar kısmen görüntülenebilir.</li>"))
    if valid is not None and valid.by_check.get("unsupported"):
        w(L("<li><b>Files that could not be checked</b> are not necessarily damaged; these types cannot be checked "
            "automatically. If they matter, open them and look.</li>",
            "<li><b>Denetlenemeyen dosyalar</b> bozuk demek değildir; bu türler otomatik denetlenemiyor. Önemliyse "
            "açıp bakın.</li>"))
    kcsv = ", <code>CARVED.manifest.csv</code>" if has_carved else ""
    w(L("<li><b>Full lists:</b> <code>VOLn_old.manifest.csv</code> (each file's status, SHA-256 hash and 8 "
        f"timestamps), <code>validation.csv</code> (content check){kcsv}. When opening them in Excel, use "
        "<i>Data &gt; From Text/CSV</i> and choose UTF-8, otherwise non-English letters look broken.</li>",
        "<li><b>Tam listeler:</b> <code>VOLn_old.manifest.csv</code> (her dosyanın durumu, SHA-256 özeti ve 8 "
        f"zaman damgası), <code>validation.csv</code> (içerik denetimi){kcsv}. Excel'de açarken "
        "<i>Veri &gt; Metinden/CSV'den</i> ile UTF-8 kodlamasını seçin, yoksa Türkçe harfler bozuk görünür.</li>"))
    w("</ol>")
    w(L('<p class="muted">ntfsrecon report · this file works on its own, no internet connection needed.</p>',
        '<p class="muted">ntfsrecon raporu · bu dosya tek başına çalışır, internet bağlantısı gerekmez.</p>'))

    title = L(f"Recovery report: {esc(case_name)}", f"Kurtarma raporu: {esc(case_name)}")
    doc = (f"<!DOCTYPE html>\n<html lang=\"{lang}\"><head><meta charset=\"utf-8\">"
           "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
           "<meta name=\"color-scheme\" content=\"light dark\">"
           f"<title>{title}</title><style>{CSS}</style></head><body><main>"
           + "\n".join(H) + f"</main><script>{JS.replace('__LANG__', lang)}</script></body></html>\n")
    path = os.path.join(out_dir, "REPORT.html")
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(doc)
    os.replace(tmp, path)
    return path
