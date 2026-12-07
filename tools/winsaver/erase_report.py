"""The erasure report: one HTML page for people and one JSON file for machines, plus an HTML copy with the serial
number masked (to show in a sales listing). Fields follow NIST SP 800-88 Rev. 2. It records facts; it is NOT a
certificate: FormatBack is open source and not certified by any authority."""
from __future__ import annotations

import hashlib
import html
import json
import os
import re

from .i18n import _, lang

# What each kind of disk can and cannot promise after one full overwrite + full read-back.
KINDS = ("hdd", "ssd", "nvme", "usb_flash", "sd", "usb_disk", "unknown")


def media_kind(d: dict) -> str:
    bus = (d.get("bus") or "").upper()
    media = (d.get("media") or "").upper()
    if bus in ("SD", "MMC"):
        return "sd"
    if bus == "NVME":
        return "nvme"
    if bus == "USB":
        if media == "HDD":
            return "usb_disk"
        return "usb_flash" if media in ("SSD", "UNSPECIFIED", "") and (d.get("size") or 0) < (300 << 30) \
            else "usb_disk"
    if media == "HDD":
        return "hdd"
    if media == "SSD":
        return "ssd"
    return "unknown"


def level(kind: str, status: str) -> tuple[str, str]:
    """(short level, plain explanation) for the report and the end message."""
    if status == "PURGED":
        return ("Purge (NIST SP 800-88 Rev. 2)",
                _("The drive ran its own Sanitize command, which erases all of its flash including the spare area "
                  "that writing cannot reach. Every sample sector checked afterwards reads differently than before.",
                  "Disk kendi Sanitize komutunu çalıştırdı; bu komut yazarak ulaşılamayan yedek alan dahil bütün "
                  "flash belleği siler. Sonradan kontrol edilen bütün örnek sektörler öncekinden farklı okunuyor."))
    if status != "CLEARED":
        return (_("Not erased completely", "Tam silinmedi"),
                _("Some sectors could not be erased or checked. Do not sell this disk; destroy it.",
                  "Bazı sektörler silinemedi ya da kontrol edilemedi. Bu diski satma; fiziksel olarak yok et."))
    if kind == "hdd":
        return ("Clear (NIST SP 800-88 Rev. 2)",
                _("Every sector was overwritten once and read back as zero. On a hard disk no published method "
                  "recovers overwritten data; one pass is what current standards ask for.",
                  "Her sektöre bir kez sıfır yazıldı ve geri okununca hepsi sıfır çıktı. Sabit diskte üzerine "
                  "yazılmış veriyi geri getiren yayımlanmış bir yöntem yok; güncel standartlar tek geçiş istiyor."))
    if kind in ("ssd", "nvme"):
        return (_("Clear (partial for flash)", "Clear (flash için kısmi)"),
                _("Every visible sector reads back as zero, so recovery programs find nothing. The SSD's hidden "
                  "spare area cannot be reached by writing; only the drive's own Sanitize command reaches it "
                  "(not available from Windows for this drive yet).",
                  "Görünen her sektör sıfır okunuyor, kurtarma programları hiçbir şey bulamaz. SSD'nin gizli yedek "
                  "alanına yazarak ulaşılamaz; oraya ancak diskin kendi Sanitize komutu ulaşır (bu disk için "
                  "Windows içinden henüz yok)."))
    if kind in ("usb_flash", "sd"):
        return (_("Clear (best possible for this media)", "Clear (bu ortam için mümkün olan en iyisi)"),
                _("Every visible sector reads back as zero. USB sticks and memory cards have no secure-erase "
                  "command at all; if very sensitive data was on it, destroy it instead of selling it.",
                  "Görünen her sektör sıfır okunuyor. USB bellek ve hafıza kartlarında hiçbir güvenli silme komutu "
                  "yok; içinde çok hassas veri olduysa satma, kır."))
    return ("Clear",
            _("Every visible sector reads back as zero. The disk type could not be determined, so hidden areas "
              "(SSD spare area, hybrid flash) may not be covered.",
              "Görünen her sektör sıfır okunuyor. Disk türü anlaşılamadı; gizli alanlar (SSD yedek alanı, hibrit "
              "flash) kapsanmamış olabilir."))


def limits(kind: str) -> list[str]:
    out = [_("Sectors the disk itself retired as bad (reallocated) are never reachable by writing.",
             "Diskin kendi kendine bozuk diye kenara ayırdığı sektörlere yazarak ulaşılamaz."),
           _("A hidden area (HPA/DCO) cannot be checked from Windows; if one exists, it was not erased.",
             "Gizli alan (HPA/DCO) Windows içinden kontrol edilemiyor; varsa silinmedi.")]
    if kind in ("ssd", "nvme", "usb_flash", "sd", "unknown", "usb_disk"):
        out.append(_("Flash memory keeps a spare area that writing cannot reach.",
                     "Flash bellek, yazarak ulaşılamayan bir yedek alan tutar."))
    return out


def _mask(serial: str) -> str:
    return "•" * max(len(serial) - 4, 0) + serial[-4:]


def _fmt_ranges(rs: list) -> str:
    return ", ".join(f"{o}+{n}" for o, n in rs[:20]) + (" …" if len(rs) > 20 else "")


def build(d: dict, kind: str, summary: dict, health: dict, version: str, case: str | None,
          method: dict | None = None) -> dict:
    st = summary["status"]
    lvl, why = level(kind, st)
    rep = dict(
        report="FormatBack erasure report", tool=f"FormatBack {version}",
        device=dict(model=d.get("model") or d.get("name"), name=d.get("name"), serial=d.get("serial") or d.get("pserial"),
                    bus=d.get("bus"), media=d.get("media"), kind=kind, size=d.get("size"),
                    sector_logical=d.get("lsector"), sector_physical=d.get("psector"),
                    hidden_area=_("could not be checked from Windows", "Windows içinden kontrol edilemedi")),
        health_before=health, recovery_case=case,
        method=dict(level=lvl, technique=_("one pass of zeros over every addressable sector (host overwrite)",
                                           "adreslenebilen her sektöre tek geçiş sıfır (host üzerine yazma)"),
                    passes=1, pattern="0x00", verification=_("full read-back, every byte must be zero",
                                                             "tam geri okuma, her bayt sıfır olmalı"),
                    standard="NIST SP 800-88 Rev. 2 (2025); IEEE 2883-2022"),
        run=dict(started=summary["started"], finished=summary["finished"], started_utc=summary.get("started_utc"),
                 finished_utc=summary.get("finished_utc"), seconds=summary["seconds"], resumes=summary["resumes"],
                 written=summary["written"], write_error_bytes=summary["write_error_bytes"],
                 write_errors=summary["write_errors"], by_drive=bool(summary.get("by_drive")),
                 sanitize_log=summary.get("sanitize_log")),
        verification=dict(read=summary["verified"], nonzero_bytes=summary["nonzero_bytes"], nonzero=summary["nonzero"],
                          unreadable_bytes=summary["unreadable_bytes"], unreadable=summary["unreadable"],
                          samples=summary["samples"]),
        result=dict(status=st, level=lvl, explanation=why), limits=limits(kind))
    if method:                                   # NVMe Sanitize: another technique, another check, fewer limits
        rep["method"].update(method)
        if st == "PURGED":
            rep["limits"] = [_("The drive's firmware carried out the erase; its correctness cannot be inspected "
                               "from outside. Drives with known Sanitize bugs exist: keep the firmware updated.",
                               "Silmeyi diskin kendi yazılımı yaptı; doğruluğu dışarıdan incelenemez. Sanitize "
                               "hatası bilinen diskler var: yazılımını güncel tut.")]
    return rep


def write(rep: dict, folder: str) -> dict:
    """Write JSON + HTML + masked HTML. Returns their paths."""
    os.makedirs(folder, exist_ok=True)
    ser = re.sub(r"[^A-Za-z0-9]", "", rep["device"]["serial"] or "disk") or "disk"
    stamp = (rep["run"]["finished"] or rep["run"]["started"] or "").replace(":", "").replace("-", "")[:15]
    base = os.path.join(folder, f"ERASE_{ser}_{stamp}")
    js = json.dumps(rep, indent=1, ensure_ascii=False)
    with open(base + ".json", "w", encoding="utf-8") as f:
        f.write(js)
    digest = hashlib.sha256(js.encode("utf-8")).hexdigest()
    with open(base + ".html", "w", encoding="utf-8") as f:
        f.write(_html(rep, digest, masked=False))
    with open(base + "_listing.html", "w", encoding="utf-8") as f:
        f.write(_html(rep, digest, masked=True))
    return dict(json=base + ".json", html=base + ".html", masked=base + "_listing.html", sha256=digest)


def _hs(n) -> str:
    n = float(n or 0)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1000 or u == "TB":
            return f"{n:.1f} {u}" if u != "B" else f"{int(n)} B"
        n /= 1000
    return str(n)


def _dur(sec) -> str:
    sec = int(sec or 0)
    return f"{sec // 3600} {_('h', 'sa')} {sec // 60 % 60} {_('min', 'dk')}"


def _html(rep: dict, digest: str, masked: bool) -> str:
    e = html.escape
    dv, rn, vf, rs = rep["device"], rep["run"], rep["verification"], rep["result"]
    ser = dv["serial"] or "-"
    if masked:
        ser = _mask(ser)
    ok = rs["status"] in ("CLEARED", "PURGED")
    smp = vf.get("samples") or {}
    hb = rep.get("health_before") or {}
    rows = [
        (_("Model", "Model"), dv["model"]), (_("Serial number", "Seri numarası"), ser),
        (_("Connection / type", "Bağlantı / tür"), f"{dv['bus']} · {dv['media'] or '-'} ({dv['kind']})"),
        (_("Capacity", "Kapasite"), f"{_hs(dv['size'])} ({dv['size']:,} {_('bytes', 'bayt')})"),
        (_("Sector size", "Sektör boyutu"), f"{dv['sector_logical']} / {dv['sector_physical']}"),
        (_("Hidden area (HPA/DCO)", "Gizli alan (HPA/DCO)"), dv["hidden_area"]),
        (_("Health before", "Önceki sağlık"), ", ".join(f"{k}={v}" for k, v in hb.items()) or
         _("not readable", "okunamadı")),
        (_("Method", "Yöntem"), rep["method"]["technique"]),
        (_("Check", "Kontrol"), rep["method"]["verification"]),
        (_("Standard", "Standart"), rep["method"]["standard"]),
        (_("Started / finished", "Başlangıç / bitiş"),
         f"{(rn['started'] or '').replace('T', ' ')} → {(rn['finished'] or '-').replace('T', ' ')}"),
        (_("Working time", "Çalışma süresi"), _dur(rn["seconds"]) + (f" · {rn['resumes']} " + _("resumes", "devam")
                                                                     if rn["resumes"] else "")),
        (_("Written", "Yazılan"), _("by the drive itself (Sanitize)", "diskin kendisi tarafından (Sanitize)")
         if rn.get("by_drive") else f"{_hs(rn['written'])} · " + _("unwritable", "yazılamayan") +
         f" {_hs(rn['write_error_bytes'])}"),
        (_("Read back", "Geri okunan"), f"{_hs(vf['read'])} · " + _("not zero", "sıfır olmayan") +
         f" {_hs(vf['nonzero_bytes'])} · " + _("unreadable", "okunamayan") + f" {_hs(vf['unreadable_bytes'])}"),
        (_("Samples before erasing", "Silmeden önce örnekler"),
         _("{a} of {n} sample sectors held data", "{n} örnek sektörün {a} tanesinde veri vardı")
         .format(a=smp.get("with_data", "-"), n=smp.get("count", "-"))),
    ]
    if rn.get("by_drive"):
        lg = rn.get("sanitize_log") or {}
        rows.append((_("Test marks", "Test işaretleri"),
                     _("{m} sample sectors marked before; {c} changed, {u} unchanged afterwards",
                       "{m} örnek sektör önceden işaretlendi; sonra {c} değişti, {u} değişmedi")
                     .format(m=smp.get("marked", "-"), c=smp.get("changed", "-"), u=smp.get("unchanged_with_data", "-"))
                     if smp.get("marked") else _("not used (erase made before v1.40)", "kullanılmadı (v1.40 öncesi silme)")))
        rows.append((_("Drive's sanitize log", "Diskin sanitize kaydı"),
                     (lg.get("state", "?") + " · " + _("global data erased", "bütün veri silindi") + ": "
                      + (_("yes", "evet") if lg.get("global_data_erased") else _("no", "hayır")))
                     if lg.get("available") else _("not available through Windows", "Windows üzerinden okunamadı")))
    rows += [
        (_("Program", "Program"), rep["tool"]),
    ]
    if rep.get("note"):
        rows.append((_("Note", "Not"), rep["note"]))
    if not masked and rep.get("recovery_case"):
        rows.append((_("Files recovered first", "Önce kurtarılan dosyalar"), rep["recovery_case"]))
    if rn["write_errors"]:
        rows.append((_("Unwritable areas (byte offset+length)", "Yazılamayan alanlar (bayt konumu+uzunluk)"),
                     _fmt_ranges(rn["write_errors"])))
    if vf["nonzero"] or vf["unreadable"]:
        rows.append((_("Areas that failed the check", "Kontrolden geçmeyen alanlar"),
                     _fmt_ranges(vf["nonzero"] + vf["unreadable"])))
    trs = "\n".join(f"<tr><th>{e(str(a))}</th><td>{e(str(b))}</td></tr>" for a, b in rows)
    lim = "\n".join(f"<li>{e(x)}</li>" for x in rep["limits"])
    title = _("Erasure report", "Silme Raporu")
    status_txt = {"CLEARED": _("ERASED AND CHECKED", "SİLİNDİ VE KONTROL EDİLDİ"),
                  "PURGED": _("ERASED BY THE DRIVE AND CHECKED", "DİSKİN KENDİSİ SİLDİ, KONTROL EDİLDİ"),
                  "PARTIAL": _("PARTIAL: NOT FULLY ERASED", "KISMİ: TAM SİLİNMEDİ"),
                  "FAILED": _("FAILED", "BAŞARISIZ"),
                  "INCOMPLETE": _("NOT FINISHED", "BİTMEDİ")}.get(rs["status"], rs["status"])
    note = _("This report records what FormatBack did and read back. It is not a certificate: FormatBack is open "
             "source and not certified by any authority.",
             "Bu rapor FormatBack'ın ne yaptığını ve ne okuduğunu kaydeder. Bir sertifika değildir: FormatBack açık "
             "kaynaklıdır ve hiçbir kurum tarafından sertifikalanmamıştır.")
    masked_note = _("Serial number partly hidden for a public listing.",
                    "Seri numarasının bir kısmı ilan için gizlendi.") if masked else ""
    return f"""<!doctype html><html lang="{lang()}"><head><meta charset="utf-8">
<title>{e(title)} · {e(dv['model'] or '')}</title>
<style>
body{{font:15px/1.5 system-ui,Segoe UI,sans-serif;max-width:860px;margin:32px auto;padding:0 16px;color:#1d2433}}
h1{{font-size:24px;margin:0 0 4px}} .sub{{color:#5b6475;margin-bottom:20px}}
.status{{padding:16px 18px;border-radius:10px;font-weight:700;font-size:18px;margin:16px 0}}
.ok{{background:#e5f6ea;color:#14532d;border:1px solid #9bd3ad}} .bad{{background:#fdecec;color:#7f1d1d;border:1px solid #f3a5a5}}
.why{{font-weight:400;font-size:15px;margin-top:6px}}
table{{border-collapse:collapse;width:100%}} th,td{{text-align:left;vertical-align:top;padding:7px 10px;border-bottom:1px solid #e3e6ec}}
th{{width:34%;color:#5b6475;font-weight:600}} .foot{{color:#5b6475;font-size:13px;margin-top:22px}}
code{{font-size:12px;word-break:break-all}}
</style></head><body>
<h1>{e(title)}</h1>
<div class="sub">{e(dv['model'] or '')} · {e(ser)}</div>
<div class="status {'ok' if ok else 'bad'}">{e(status_txt)} · {e(rs['level'])}
<div class="why">{e(rs['explanation'])}</div></div>
<table>{trs}</table>
<h3>{e(_('What no overwrite can reach', 'Hiçbir üzerine yazmanın ulaşamadığı yerler'))}</h3>
<ul>{lim}</ul>
<div class="foot">{e(note)} {e(masked_note)}<br>
{e(_('Fingerprint of the machine-readable record (JSON)', 'Makine kaydının (JSON) parmak izi'))} SHA-256: <code>{digest}</code></div>
</body></html>
"""
