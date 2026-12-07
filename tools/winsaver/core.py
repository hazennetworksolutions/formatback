"""FormatBack for Windows: the steps. Used by the app window (winsaver.app) and the console menu.

Safety rules kept here (never weaken):
  * the system disk (boot/system/C:) is never offered, wiped, used as target or as source;
  * a source is only imaged when it is OFFLINE (Windows does not mount it) and it is not one of "our" disks;
  * the source is opened GENERIC_READ only; the target must be another disk;
  * every destructive or long step is confirmed by a typed word (PROTECT, TARGET, IMAGE, CONTINUE, SPLIT, UNPROTECT);
  * secure erase (cmd_erase) only offers offline disks that are not the system disk, the target, one of yours or a
    source with an unfinished image; its word ERASE-xxxx carries the last 4 characters of THAT disk's serial, and the
    disk is checked again right before the first write. Only eraser.py opens a disk for writing.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import stat
import subprocess
import sys
import time

from . import windisk as W
from .i18n import _
from .imager import Imager, sha256_file
from .mapfile import Mapfile
from .ui import Stop, stop_event, ui

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)
ROOT = os.path.dirname(TOOLS)                                    # FormatBack/
POOL, VDISK, LABEL = "FormatBackPool", "FormatBackTarget", "FORMATBACK"
LEGACY_POOLS = [("DiskSaverHavuz", "DiskSaverHedef")]       # made under the old name (DiskSaver, until v1.35)


def _migrate(old: str, new: str) -> bool:
    """Version 1.35 and older used Turkish names (windows/durum, durum.json, silme/). Rename once; a file may be
    held open for a moment by the server that is just exiting, so retry a little. False: the old name stays."""
    if os.path.exists(new) or not os.path.exists(old):
        return True
    for _i in range(20):
        try:
            os.rename(old, new)
            return True
        except OSError:
            time.sleep(0.25)
    return False


def _state_dir_default() -> str:
    new, old = os.path.join(ROOT, "windows", "state"), os.path.join(ROOT, "windows", "durum")
    return new if _migrate(old, new) else old


def set_state_dir(path: str) -> None:
    global STATE_DIR
    STATE_DIR = path
    _migrate(os.path.join(path, "durum.json"), os.path.join(path, "state.json"))
    _migrate(os.path.join(path, "silme"), os.path.join(path, "erase"))
    _migrate(os.path.join(path, "SILME_RAPORLARI"), os.path.join(path, "ERASE_REPORTS"))


STATE_DIR = ""
set_state_dir(_state_dir_default())                              # kept next to the program (portable)


def state_file() -> str:
    p = os.path.join(STATE_DIR, "state.json")
    old = os.path.join(STATE_DIR, "durum.json")
    return old if not os.path.exists(p) and os.path.exists(old) else p


def die(msg: str):
    raise Stop(msg)


def load_state() -> dict:
    try:
        with open(state_file(), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_state(st: dict) -> None:
    os.makedirs(STATE_DIR, exist_ok=True)
    tmp = state_file() + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f, indent=1, ensure_ascii=False)
    os.replace(tmp, state_file())


def hs(n) -> str:
    n = float(n or 0)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1000 or u == "TB":
            return f"{n:.1f} {u}" if u != "B" else f"{int(n)} B"
        n /= 1000
    return str(n)


def keep_awake(on: bool) -> None:
    try:
        import ctypes
        ES_CONTINUOUS, ES_SYSTEM_REQUIRED = 0x80000000, 0x00000001
        ctypes.windll.kernel32.SetThreadExecutionState(ES_CONTINUOUS | (ES_SYSTEM_REQUIRED if on else 0))
    except Exception:  # noqa: BLE001
        pass


def serial(d: dict) -> str:
    return d.get("serial") or d.get("pserial") or ""


def is_system(d: dict) -> bool:
    return bool(d["boot"] or d["system"] or "C" in d["letters"])


def disk_label(d: dict) -> str:
    letters = ", ".join(x + ":" for x in d["letters"])
    return f"#{d['number']}  {d['name']}  ·  {serial(d) or '-'}  ·  {d['bus']}  ·  {hs(d['size'])}" + \
           (f"  ·  {letters}" if letters else "")


def disk_rows(d: dict) -> list[tuple[str, str]]:
    """The facts a person checks before a step changes a disk (shown as a table above the typed word)."""
    letters = ", ".join(x + ":" for x in d.get("letters") or [])
    rows = [(_("Disk", "Disk"), f"#{d['number']}  {d['name']}"),
            (_("Serial", "Seri"), serial(d) or "-"),
            (_("Size", "Boyut"), hs(d["size"])),
            (_("Connection", "Bağlantı"), d.get("bus") or "-")]
    if letters:
        rows.append((_("In Windows as", "Windows'ta"), letters))
    used = used_bytes(d)
    if d.get("volumes"):
        rows.append((_("Data on it", "Üzerindeki veri"), hs(used)))
    return rows


# ============================================================================================== disk roles
def roles(d: dict, st: dict) -> list[str]:
    """Codes: system, safe, target, pool, source, released, unknown."""
    r = []
    if d["key"] in st.get("released", []) and not is_system(d):
        return ["released"]
    if is_system(d):
        r.append("system")
    if st.get("target_key") and d["key"] == st["target_key"]:
        r.append("target")
    if d["key"] in st.get("pool_members", []):
        r.append("pool")
    if d["key"] in st.get("sources", []):
        r.append("source")
    elif d["key"] in st.get("safe", []) and not r:
        r.append("safe")
    elif st.get("protect") and not r:
        r.append("unknown")
    return r


def ours(d: dict, st: dict) -> bool:
    if d["key"] in st.get("released", []):       # handed back to Windows by the person (see cmd_release)
        return True
    if d["key"] in st.get("sources", []):
        return False
    return (d["key"] in st.get("safe", []) or is_system(d)
            or (bool(st.get("target_key")) and d["key"] == st["target_key"]) or d["key"] in st.get("pool_members", []))


def guard_new_disks(st: dict, disks: list[dict]) -> list[dict]:
    """Any disk that is not ours and not offline: take it offline + read-only NOW."""
    acted = []
    for d in disks:
        if ours(d, st):
            continue
        if not d["offline"] or not d["readonly"]:
            W.set_offline_readonly(d["number"])
            acted.append(d)
    return acted


def show_disks(disks=None, st=None) -> list[dict]:
    st = load_state() if st is None else st
    disks = W.list_disks() if disks is None else disks
    names = {"system": _("SYSTEM", "SİSTEM"), "safe": _("yours", "senin"), "target": _("TARGET", "HEDEF"),
             "pool": _("in target", "hedefte"), "source": _("SOURCE", "KAYNAK"), "unknown": _("SOURCE?", "KAYNAK?")}
    for d in sorted(disks, key=lambda x: x["number"]):
        st_txt = _("offline", "çevrimdışı") if d["offline"] else _("online", "çevrimiçi")
        if d["readonly"]:
            st_txt += ", " + _("read-only", "salt-okunur")
        rl = " ".join(f"[{names[x]}]" for x in roles(d, st))
        ui().say(f"  {disk_label(d)}  ·  {st_txt} {rl}")
    return disks


# ============================================================================================== protection
def cmd_status() -> None:
    st = load_state()
    ui().say(f"FormatBack · {_('administrator', 'yönetici')}: {_('yes', 'evet') if W.is_admin() else _('NO', 'HAYIR')} · "
             f"{_('protection', 'koruma')}: {_('ON', 'AÇIK') if st.get('protect') else _('off', 'kapalı')} · "
             f"SAN: {W.san_policy()}")
    if st.get("target_path"):
        ui().say(f"{_('Target', 'Hedef')}: {st['target_path']}")
    show_disks(st=st)


def cmd_protect() -> None:
    st = load_state()
    disks = W.list_disks()
    show_disks(disks, st)
    cand = [d for d in disks if not is_system(d) and d["key"] not in st.get("pool_members", [])
            and d["key"] != st.get("target_key")]
    picked = ui().choose(
        _("Is the disk to recover plugged in right now?", "Kurtarılacak disk şu an takılı mı?"),
        _("If it is, pick it: it is switched off for Windows at once (offline + read-only) and marked as the "
          "SOURCE. Every disk you do NOT pick is recorded as one of YOUR disks.",
          "Takılıysa seç: Windows için hemen kapatılır (çevrimdışı + salt-okunur) ve KAYNAK olarak işaretlenir. "
          "Seçmediğin her disk SENİN diskin olarak kaydedilir."),
        [(str(d["number"]), disk_label(d)) for d in cand],
        none_label=_("No, it is not plugged in", "Hayır, takılı değil"))
    src = next((d for d in disks if picked and d["number"] == int(picked[0])), None)
    if src:
        ui().say(_("Switching off disk #{n} for Windows (offline + read-only)...",
                   "Disk #{n} Windows için kapatılıyor (çevrimdışı + salt-okunur)...").format(n=src["number"]))
        W.set_offline_readonly(src["number"])
        ui().ok(_("The disk to recover is switched off: Windows will not touch it.",
                  "Kurtarılacak disk kapatıldı: Windows artık ona dokunmaz."))
        st.setdefault("sources", [])
        if src["key"] not in st["sources"]:
            st["sources"].append(src["key"])
        st["released"] = [k for k in st.get("released", []) if k != src["key"]]
        save_state(st)
    mine = [d for d in disks if (not src or d["key"] != src["key"]) and d["key"] not in st.get("sources", [])]
    usb = [d for d in mine if d["bus"] == "USB"]
    ui().confirm("PROTECT", _("Turn protection on", "Korumayı aç"),
                 _("These disks will be recorded as YOURS. The disk to recover must NOT be in this list:\n",
                   "Şu diskler SENİN diskin olarak kaydedilecek. Kurtarılacak disk bu listede OLMAMALI:\n")
                 + "\n".join("  • " + disk_label(d) for d in mine)
                 + ("\n\n" + _("Careful: a USB disk is in the list. Is it really yours?",
                               "Dikkat: listede USB disk var. Gerçekten senin mi?") if usb else "")
                 + "\n\n" + _("From now on Windows will not open any newly plugged-in disk.",
                              "Bundan sonra Windows yeni takılan hiçbir diski açmayacak."))
    st["letters_seen"] = {**st.get("letters_seen", {}), **{serial(d): d["letters"] for d in mine if d["letters"]}}
    if not st.get("protect"):
        st["prev_san"] = W.san_policy()
        st["prev_automount"] = W.automount_enabled()
    st["safe"] = sorted({d["key"] for d in mine} | set(st.get("safe", [])))
    W.set_san_policy("OfflineAll")
    W.set_automount(False)
    st["protect"] = True
    save_state(st)
    ui().ok(_("Protection is ON. New disks stay offline.", "Koruma AÇIK. Yeni diskler çevrimdışı kalacak."))


def cmd_unprotect() -> None:
    st = load_state()
    if not st.get("protect"):
        ui().say(_("Protection is already off.", "Koruma zaten kapalı."))
        return
    ui().confirm("UNPROTECT", _("Turn protection off", "Korumayı kapat"),
                 _("After this, Windows opens newly plugged-in disks again. Unplug the recovered disk first.",
                   "Bundan sonra Windows yeni takılan diskleri yine açar. Önce kurtarılan diski çıkar."))
    prev = st.get("prev_san") or "OnlineAll"
    W.set_san_policy(prev if prev in ("OfflineAll", "OfflineShared", "OnlineAll", "OfflineInternal") else "OnlineAll")
    W.set_automount(st.get("prev_automount") is not False)
    st["protect"] = False
    save_state(st)
    ui().ok(_("Protection is off (previous settings restored).", "Koruma kapatıldı (önceki ayarlar geri yüklendi)."))
    # disks FormatBack switched off stay switched off until someone switches them on again: say so and offer it
    st, disks = load_state(), W.list_disks()
    left = [d for d in disks if (d["offline"] or d["readonly"]) and not is_system(d)]
    if not left:
        return
    ok = [d for d in left if release_kind(d, st, list_cases(st))[0]]
    for d in left:
        if d not in ok:
            ui().say(f"  {disk_label(d)}: " + _("stays switched off", "kapalı kalıyor") + " — "
                     + "; ".join(release_kind(d, st, list_cases(st))[1]))
    if ok:
        picked = ui().choose(_("Give these disks back to Windows?", "Bu diskleri Windows'a geri vereyim mi?"),
                             _("They are still switched off (offline, read-only). Picked disks are switched on and "
                               "get a drive letter; an erased disk is formatted (NTFS).",
                               "Hâlâ kapalılar (çevrimdışı, salt-okunur). Seçtiğin diskler açılır ve harf alır; "
                               "silinmiş disk formatlanır (NTFS)."),
                             [(_identity(d), disk_label(d)) for d in ok], multi=True,
                             none_label=_("No, leave them switched off", "Hayır, kapalı kalsınlar"))
        for ident in picked:
            d = next((x for x in ok if _identity(x) == ident), None)
            if d:
                _give_back(d)


# ============================================================================================== target
def _target_folder_back(st: dict) -> bool:
    """The target drive is still there but its folder was deleted (after the results were moved away): make the
    folder again instead of offering to erase and join disks."""
    tp = st.get("target_path") or ""
    root = os.path.splitdrive(tp)[0] + os.sep
    if not tp or os.path.isdir(tp) or not os.path.isdir(root):
        return False
    if not any(d["key"] == st.get("target_key") for d in W.list_disks()):
        return False
    os.makedirs(tp, exist_ok=True)
    ui().ok(_("The target folder was missing; it was made again: {p}", "Hedef klasörü yoktu, yeniden açıldı: {p}")
            .format(p=tp))
    return True


def target_members(st: dict, disks: list[dict] | None = None) -> list[dict]:
    """The disks the target was made of: serial, name and the letters they had before (for the window and for
    messages that say why a disk is not offered)."""
    names = st.get("pool_names") or {}
    seen = st.get("letters_seen") or {}
    out = []
    for ser, letters in (st.get("pool_orig") or {}).items():
        out.append(dict(serial=ser, name=names.get(ser) or "", letters=list(letters or seen.get(ser) or [])))
    if not out and st.get("target_key") and disks is not None:      # a single plain disk as the target
        d = next((x for x in disks if x["key"] == st["target_key"]), None)
        if d:
            out.append(dict(serial=serial(d), name=d["name"], letters=list(d["letters"])))
    return out


def target_note(st: dict) -> str:
    """Why the disks of the target are not offered, and how to get them back ('' without a target)."""
    mem = target_members(st)
    tp = st.get("target_path") or ""
    if not tp or not mem:
        return ""
    drive = os.path.splitdrive(tp)[0] or tp
    desc = ", ".join((m["name"] or m["serial"]) + (" (" + _("was", "eskiden") + " " + ", ".join(x + ":" for x in m["letters"]) + ")"
                                                    if m["letters"] else "") for m in mem)
    return _("Not listed: {m}, part of the target {t}. Split the target first (step 2).",
             "Listede yok: {m}, hedef {t} içinde. Önce hedefi böl (2. adım).").format(m=desc, t=drive)


def cmd_target() -> None:
    st = load_state()
    _target_folder_back(st)
    if st.get("target_path") and os.path.isdir(st["target_path"]):
        ui().ok(_("The target is ready: {p}", "Hedef hazır: {p}").format(p=st["target_path"]))
        return
    disks = W.list_disks()
    cand = [d for d in disks if not is_system(d) and d["key"] not in st.get("sources", []) and d["bus"] != "USB"]
    if not cand:
        die(_("No disk can be used as target (the system disk and USB disks are never offered).",
              "Hedef olabilecek disk yok (sistem diski ve USB diskler hiç gösterilmez)."))
    cases0, prot0 = list_cases(st), _protected_numbers(st)
    picked = ui().choose(
        _("Pick the target disks", "Hedef diskleri seç"),
        _("Selected disks are joined into one drive for images and results. A disk in the target cannot be "
          "securely erased until the target is split; erase it first if you need an erase report.",
          "Seçilen diskler imaj ve sonuçlar için tek sürücüde birleştirilir. Hedefteki bir disk, hedef bölünene "
          "kadar güvenli silinemez; silme raporu gerekiyorsa önce sil."),
        [(str(d["number"]), disk_label(d) + ("  ·  " + _("securely erased", "güvenli silindi")
                                             if release_kind(d, st, cases0, prot0)[0] == "erased" else ""))
         for d in cand], multi=True)
    chosen = [d for d in cand if str(d["number"]) in picked]
    if not chosen:
        die(_("Nothing picked.", "Hiçbir şey seçilmedi."))
    cases, prot = list_cases(st), _protected_numbers(st)
    for d in chosen:
        used = used_bytes(d)
        erased = release_kind(d, st, cases, prot)[0] == "erased"
        if st.get("protect") and d["key"] not in st.get("safe", []) and d["key"] not in st.get("released", []) \
                and not erased:
            die(_("Disk #{n} is not one of your disks (it may be the source). It cannot be picked.",
                  "Disk #{n} senin disklerinden değil (kaynak olabilir). Seçilemez.").format(n=d["number"]))
        if used > 2e9:
            die(_("Disk #{n} holds {u} of data. Empty it first (it will be erased).",
                  "Disk #{n} üzerinde {u} veri var. Önce boşalt (bu disk silinecek).").format(n=d["number"], u=hs(used)))
    rows = []
    for i, d in enumerate(chosen, 1):
        rows.append((_("Disk {i}", "Disk {i}").format(i=i), f"#{d['number']}  {d['name']}  ·  {serial(d) or '-'}  ·  "
                     f"{hs(d['size'])}" + ("  ·  " + ", ".join(x + ":" for x in d["letters"]) if d["letters"] else "")))
    rows += [(_("Result", "Sonuç"), _("One NTFS drive, about {s}", "Tek NTFS sürücü, yaklaşık {s}")
              .format(s=hs(sum(d["size"] for d in chosen)))),
             (_("Undo", "Geri alma"), _("Split the target (step 2)", "Hedefi böl (2. adım)"))]
    ui().confirm("TARGET", _("Prepare target", "Hedefi hazırla"),
                 _("All data on these disks is deleted.", "Bu disklerdeki bütün veri silinir."),
                 danger=True, rows=rows, action=_("Prepare target", "Hedefi hazırla"))
    serials = [serial(d) for d in chosen]
    numbers = [d["number"] for d in chosen]
    letter = W.free_letter()
    ser_ps = ",".join("'" + s.replace("'", "") + "'" for s in serials)
    num_ps = ",".join(str(n) for n in numbers)
    ui().say(_("Preparing the target (1-2 minutes)...", "Hedef hazırlanıyor (1-2 dakika)..."))
    # 1) verify by serial and wipe (each disk was confirmed above; never the system disk)
    W.ps(f"""
$nums = @({num_ps}); $sers = @({ser_ps})
foreach ($n in $nums) {{
  $d = Get-Disk -Number $n
  if ($d.IsBoot -or $d.IsSystem) {{ throw "Disk $n is a system disk. STOP." }}
  if ($sers -notcontains ([string]$d.SerialNumber).Trim()) {{ throw "Disk $n serial number differs. STOP." }}
  if ($d.IsOffline) {{ Set-Disk -Number $n -IsOffline $false }}
  if ($d.IsReadOnly) {{ Set-Disk -Number $n -IsReadOnly $false }}
  if ($d.PartitionStyle -ne 'RAW') {{ Clear-Disk -Number $n -RemoveData -RemoveOEM -Confirm:$false }}
}}
'null'
""", timeout=600)
    mode = "pool"
    try:
        # 2) Storage Spaces (simple). The provider cache is often stale right after Clear-Disk ("Insufficient
        #    Capacity"): refresh and retry. Physical disks are picked by DeviceId = the disk numbers checked above.
        W.ps(f"""
$nums = @({num_ps})
$pd = @()
for ($i = 0; $i -lt 30; $i++) {{
  Update-HostStorageCache -ErrorAction SilentlyContinue
  Update-StorageProviderCache -DiscoveryLevel Full -ErrorAction SilentlyContinue
  $pd = @(Get-PhysicalDisk | Where-Object {{ $nums -contains [int]$_.DeviceId -and $_.CanPool }})
  if ($pd.Count -eq $nums.Count) {{ break }}
  Start-Sleep -Seconds 2
}}
if ($pd.Count -ne $nums.Count) {{
  $why = (Get-PhysicalDisk | Where-Object {{ $nums -contains [int]$_.DeviceId }} | ForEach-Object {{ "disk $($_.DeviceId): $($_.CannotPoolReason)" }}) -join '; '
  throw "Cannot pool: $why"
}}
$ss = Get-StorageSubSystem | Where-Object {{ $_.FriendlyName -like 'Windows Storage*' }} | Select-Object -First 1
New-StoragePool -FriendlyName '{POOL}' -StorageSubSystemUniqueId $ss.UniqueId -PhysicalDisks $pd | Out-Null
New-VirtualDisk -StoragePoolFriendlyName '{POOL}' -FriendlyName '{VDISK}' -ResiliencySettingName Simple -ProvisioningType Fixed -UseMaximumSize | Out-Null
$vd = Get-VirtualDisk -FriendlyName '{VDISK}' | Get-Disk
if ($vd.IsOffline) {{ Set-Disk -Number $vd.Number -IsOffline $false }}
if ($vd.IsReadOnly) {{ Set-Disk -Number $vd.Number -IsReadOnly $false }}
Initialize-Disk -Number $vd.Number -PartitionStyle GPT
New-Partition -DiskNumber $vd.Number -UseMaximumSize -DriveLetter '{letter}' | Format-Volume -FileSystem NTFS -NewFileSystemLabel '{LABEL}' -Confirm:$false | Out-Null
'null'
""", timeout=900)
    except RuntimeError as e:
        # 3) fallback: a spanned volume on dynamic disks (diskpart), same result: one big drive
        ui().warn(_("Storage Spaces could not join them ({e}). Trying the fallback (spanned volume).",
                    "Depolama Alanları ile birleştirilemedi ({e}). Yedek yöntem deneniyor (yayılmış birim).")
                  .format(e=str(e)[-300:]))
        W.ps("""
$p = Get-StoragePool -FriendlyName '%s' -ErrorAction SilentlyContinue
if ($p) { Get-VirtualDisk -StoragePool $p -ErrorAction SilentlyContinue | Remove-VirtualDisk -Confirm:$false; Remove-StoragePool -FriendlyName '%s' -Confirm:$false }
'null'
""" % (POOL, POOL), timeout=300)
        first, rest = numbers[0], numbers[1:]
        lines = []
        for n in numbers:
            lines += [f"select disk {n}", "convert gpt noerr", "convert dynamic noerr"]
        lines += [f"create volume simple disk={first}"]
        lines += [f"extend disk={n}" for n in rest]
        lines += [f"format fs=ntfs quick label={LABEL}", f"assign letter={letter}"]
        for d in W.list_disks():     # re-check right before diskpart
            if d["number"] in numbers and (is_system(d) or serial(d) not in serials):
                die(_("Disk numbers seem to have changed. STOP.", "Disk numaraları değişmiş görünüyor. DUR."))
        W._diskpart(lines)
        mode = "span"
    tgt = next((d for d in W.list_disks() if letter in d["letters"]), None)
    if not tgt:
        die(_("The target drive was not created.", "Hedef sürücü oluşmadı."))
    path = W.target_dir(letter)
    os.makedirs(path, exist_ok=True)
    seen = st.get("letters_seen", {})
    st.update(target_key=tgt["key"], target_mode=mode, target_path=path,
              pool_members=sorted(set(st.get("pool_members", [])) | {d["key"] for d in chosen}),
              pool_orig={serial(d): (d["letters"] or seen.get(serial(d), [])) for d in chosen},
              pool_names={serial(d): d["name"] for d in chosen},
              safe=sorted(set(st.get("safe", [])) | {tgt["key"]}))
    save_state(st)
    ui().ok(_("Target ready: {p} ({f} free)", "Hedef hazır: {p} (boş {f})").format(p=path, f=hs(W.free_bytes(path))))


def cmd_target_restore() -> None:
    """Undo the target: delete the combined drive and give the disks back as separate empty NTFS drives."""
    st = load_state()
    orig = st.get("pool_orig") or {}
    if not orig:
        die(_("There is no combined target to undo.", "Geri alınacak birleşik hedef yok."))
    tp = st.get("target_path") or ""
    used = W.volume_used(tp) if tp and os.path.isdir(tp) else 0
    mem = target_members(st)
    rows = [(_("Drive", "Sürücü"), tp[:2] or "?"),
            (_("Data on it", "Üzerindeki veri"), _("{u} (images and recovered files)", "{u} (imajlar ve kurtarılan dosyalar)")
             .format(u=hs(used))),
            (_("Disks", "Diskler"), ", ".join((m["name"] or m["serial"]) + (" → " + m["letters"][0] + ":" if m["letters"] else "")
                                              for m in mem) or "?"),
            (_("Result", "Sonuç"), _("Separate, empty NTFS drives", "Ayrı, boş NTFS sürücüler"))]
    ui().confirm("SPLIT", _("Split target", "Hedefi böl"),
                 _("Everything on the target is deleted. Copy recovered files elsewhere first.",
                   "Hedefteki her şey silinir. Kurtarılan dosyaları önce başka yere kopyala."),
                 danger=True, rows=rows, action=_("Split target", "Hedefi böl"))
    if st.get("target_mode") == "span" and tp:
        W._diskpart([f"select volume {tp[0]}", "delete volume"])
        nums = [d["number"] for d in W.list_disks() if serial(d) in orig]
        lines = []
        for n in nums:
            lines += [f"select disk {n}", "clean", "convert basic noerr"]
        if nums:
            W._diskpart(lines)
    for pool, vdisk in [(POOL, VDISK)] + LEGACY_POOLS:
        W.ps(f"""
$vd = Get-VirtualDisk -FriendlyName '{vdisk}' -ErrorAction SilentlyContinue
if ($vd) {{ Remove-VirtualDisk -FriendlyName '{vdisk}' -Confirm:$false }}
$pool = Get-StoragePool -FriendlyName '{pool}' -ErrorAction SilentlyContinue
if ($pool) {{ Remove-StoragePool -FriendlyName '{pool}' -Confirm:$false }}
'null'
""", timeout=600)
    time.sleep(3)
    for ser, letters in orig.items():
        letter = (letters or [""])[0]
        if not letter:
            ans = ui().text(_("Drive letter", "Sürücü harfi"),
                            _("Which drive letter for the disk with serial {s}? (empty: Windows picks)",
                              "Seri {s} diskine hangi harf verilsin? (boş: Windows seçer)").format(s=ser), "")
            letter = ans[:1].upper() if ans[:1].isalpha() else ""
        sp = ser.replace("'", "")
        W.ps(f"""
$d = Get-Disk | Where-Object {{ ([string]$_.SerialNumber).Trim() -eq '{sp}' }} | Select-Object -First 1
if (-not $d) {{ throw "Serial {sp} not found" }}
if ($d.IsBoot -or $d.IsSystem) {{ throw "System disk. STOP." }}
if ($d.IsOffline) {{ Set-Disk -Number $d.Number -IsOffline $false }}
if ($d.IsReadOnly) {{ Set-Disk -Number $d.Number -IsReadOnly $false }}
if ($d.PartitionStyle -ne 'RAW') {{ Clear-Disk -Number $d.Number -RemoveData -RemoveOEM -Confirm:$false }}
Initialize-Disk -Number $d.Number -PartitionStyle GPT
$p = if ('{letter}') {{ New-Partition -DiskNumber $d.Number -UseMaximumSize -DriveLetter '{letter}' }} else {{ New-Partition -DiskNumber $d.Number -UseMaximumSize -AssignDriveLetter }}
$p | Format-Volume -FileSystem NTFS -NewFileSystemLabel 'Local Disk' -Confirm:$false | Out-Null
'null'
""", timeout=600)
    st["safe"] = [k for k in st.get("safe", []) if k != st.get("target_key")]     # the combined drive is gone
    for k in ("target_key", "target_path", "pool_members", "pool_orig", "pool_names", "target_mode"):
        st.pop(k, None)
    back = [d for d in W.list_disks() if serial(d) in orig and not is_system(d)]
    st["safe"] = sorted(set(st.get("safe", [])) | {d["key"] for d in back})        # yours again: left switched on
    save_state(st)
    ui().ok(_("The disks are separate and empty again.", "Diskler yine ayrı ve boş."))


# ============================================================================================== source
def source_checks(d: dict, st: dict) -> list[str]:
    errs = []
    if is_system(d):
        errs.append(_("this is the SYSTEM disk", "bu SİSTEM diski"))
    if d["key"] not in st.get("sources", []) and (
            d["key"] in st.get("safe", []) or d["key"] in st.get("pool_members", []) or d["key"] == st.get("target_key")):
        errs.append(_("this is one of your disks / the target", "bu senin disklerinden / hedef"))
    if not d["offline"]:
        errs.append(_("the disk is ONLINE (Windows may have opened it); it must be offline",
                      "disk ÇEVRİMİÇİ (Windows açmış olabilir); çevrimdışı olmalı"))
    return errs


def identify(n: int) -> dict:
    st = load_state()
    d = W.disk_by_number(n)
    ui().say(f"— {_('Disk', 'Disk')} #{d['number']}: {d['name']} · {_('serial', 'seri')} {serial(d) or '-'} · {d['bus']} · "
             f"{hs(d['size'])} · {_('sector', 'sektör')} {d['lsector']}/{d['psector']} · {d['style']}")
    d["health"], d["smart"] = disk_health(d)
    errs = source_checks(d, st)
    if errs:
        ui().warn(_("Cannot be used as source right now: ", "Şu an kaynak olarak kullanılamaz: ") + "; ".join(errs))
    else:
        ui().ok(_("Ready to be imaged (offline, not one of your disks).",
                  "İmaj alınmaya hazır (çevrimdışı, senin disklerinden değil)."))
    return d


def _alnum(s: str) -> str:
    return "".join(ch for ch in s.upper() if ch.isalnum())


def smart_entries_for(d: dict, entries: list[dict]) -> list[dict]:
    """The SMART entry of THIS disk. Windows names it by device path, with the model split into an 8-character
    vendor and a 16-character product (SCSI\\Disk&Ven_ST1000DM&Prod_003-1ER162\\...). Two disks of the same model
    cannot be told apart: then nothing is returned (never show another disk's health)."""
    model = _alnum(d.get("model") or d.get("name") or "")
    if len(model) < 6:
        return []
    names = [(e, _alnum((e.get("instance") or "").upper().replace("&VEN_", "").replace("&PROD_", "")))
             for e in entries]
    for key in (model[:24], model[:14]):        # whole model first; the product part may be cut short
        mine = [e for e, n in names if key in n]
        if mine:
            return mine if len(mine) == 1 else []
    return []


def disk_health(d: dict, purpose: str = "image") -> tuple[str, dict]:
    """Print the disk's reliability counters and SMART; returns ('ok'|'bad'|'unknown', numbers for reports)."""
    info = W.smart_info(d["number"])
    numbers: dict = {}
    rel = info.get("reliability")
    if isinstance(rel, dict):
        ui().say(f"  {_('Reliability', 'Güvenilirlik')}: {_('temperature', 'sıcaklık')} {rel.get('Temperature')} · "
                 f"{_('power-on hours', 'çalışma saati')} {rel.get('PowerOnHours')} · "
                 f"{_('uncorrected read errors', 'düzeltilemeyen okuma hatası')} {rel.get('ReadErrorsUncorrected')}")
        numbers.update(temperature=rel.get("Temperature"), power_on_hours=rel.get("PowerOnHours"),
                       read_errors_uncorrected=rel.get("ReadErrorsUncorrected"))
    smart_bad, seen = False, False
    if d["bus"].upper() in ("SATA", "ATA", "RAID") and info.get("smart_raw"):
        # Windows lists SMART for EVERY ATA disk; keep only the entry whose device path names this model
        # (e.g. SCSI\Disk&Ven_TOSHIBA&Prod_MQ04ABF100\...). Never show another disk's health.
        mine = smart_entries_for(d, info["smart_raw"])
        if not mine:
            ui().say("  SMART: " + _("could not be matched to this disk.", "bu diskle eşleştirilemedi."))
        for ent in mine:
            at = W.parse_smart(ent.get("data") or [])
            if at:
                seen = True
                ui().say(f"  SMART: reallocated(5)={at.get(5)} pending(197)={at.get(197)} "
                         f"uncorrectable(198)={at.get(198)} CRC(199)={at.get(199)} hours(9)={at.get(9)}"
                         + ("  FAILURE PREDICTED!" if ent.get("predict") else ""))
                smart_bad |= (at.get(197) or 0) + (at.get(198) or 0) > 0 or (at.get(5) or 0) > 50
                numbers.update(reallocated=at.get(5), pending=at.get(197), uncorrectable=at.get(198),
                               crc=at.get(199), hours=at.get(9), predict_failure=bool(ent.get("predict")))
    if not seen and d["bus"].upper() == "NVME":
        from . import nvme as N
        try:
            hl = N.query_health(d["number"])
        except Exception:  # noqa: BLE001 - not every driver answers
            hl = None
        if hl:
            seen = True
            ui().say(f"  NVMe: {_('critical warning', 'kritik uyarı')} {hl['critical_warning']} · "
                     f"{_('spare', 'yedek alan')} {hl['available_spare']} % · {_('used', 'aşınma')} "
                     f"{hl['percentage_used']} % · {_('power-on hours', 'çalışma saati')} {hl['power_on_hours']} · "
                     f"{_('media errors', 'ortam hatası')} {hl['media_errors']} · "
                     f"{_('unsafe shutdowns', 'güvensiz kapanma')} {hl['unsafe_shutdowns']}")
            smart_bad |= bool(hl["critical_warning"]) or hl["media_errors"] > 0
            numbers.update(power_on_hours=hl["power_on_hours"], media_errors=hl["media_errors"],
                           percentage_used=hl["percentage_used"], available_spare=hl["available_spare"],
                           critical_warning=hl["critical_warning"], unsafe_shutdowns=hl["unsafe_shutdowns"],
                           **({"temperature": hl["temperature"]} if hl["temperature"] is not None else {}))
    if not seen:
        ui().say("  SMART: " + (_("not readable (USB enclosures usually block it). Health: UNKNOWN.",
                                  "okunamadı (USB kutuları genelde geçirmez). Sağlık: BİLİNMİYOR.")
                                if d["bus"].upper() == "USB" else
                                _("Windows gave no SMART data for this disk. Health: UNKNOWN.",
                                  "Windows bu disk için SMART bilgisi vermedi. Sağlık: BİLİNMİYOR.")))
    if smart_bad and purpose == "image":
        ui().warn(_("Bad/reallocated sectors reported. Image it once, carefully; do nothing else with it.",
                    "Bozuk/yeniden atanmış sektör var. İmajı tek seferde, dikkatle al; başka işlem yapma."))
    return ("bad" if smart_bad else ("ok" if seen else "unknown")), numbers


def cmd_source(timeout: int = 1800) -> list[dict]:
    """Find the disk to recover: already registered and plugged in, or wait for it to be plugged in."""
    st = load_state()
    if not st.get("protect"):
        die(_("Turn protection on first (step 1).", "Önce korumayı aç (1. adım)."))
    disks = W.list_disks()
    for d in guard_new_disks(st, disks):
        ui().warn(_("Disk #{n} was online: switched off for Windows right away.",
                    "Disk #{n} çevrimiçiydi: Windows için hemen kapatıldı.").format(n=d["number"]))
    found = [d for d in W.list_disks() if not ours(d, st)]
    if not found:
        ui().say(_("Plug in the disk to recover now (USB or SATA). Waiting...",
                   "Kurtarılacak diski şimdi tak (USB ya da SATA). Bekleniyor..."))
        t0 = time.time()
        while not found and time.time() - t0 < timeout:
            if stop_event.is_set():
                die(_("Stopped.", "Durduruldu."))
            time.sleep(0.5)
            disks = W.list_disks()
            for d in guard_new_disks(st, disks):
                ui().warn(_("Disk #{n} switched off for Windows the moment it appeared.",
                            "Disk #{n} görünür görünmez Windows için kapatıldı.").format(n=d["number"]))
            found = [d for d in W.list_disks() if not ours(d, st)]
        if not found:
            die(_("No new disk appeared.", "Yeni disk görülmedi."))
    st = load_state()
    st.setdefault("sources", [])
    for d in found:
        if d["key"] not in st["sources"]:
            st["sources"].append(d["key"])
    save_state(st)
    return [identify(d["number"]) for d in found]


# ============================================================================================== image
def _identity(d: dict) -> str:
    return f"{serial(d)}|{d['size']}"


def list_cases(st: dict | None = None) -> list[dict]:
    st = load_state() if st is None else st
    tp = st.get("target_path") or ""
    out = []
    if not tp or not os.path.isdir(tp):
        return out
    for name in sorted(os.listdir(tp)):
        case = os.path.join(tp, name)
        idf = os.path.join(case, "source_id.txt")
        if name == "TEST" or not os.path.isfile(idf):
            continue
        try:
            with open(idf, encoding="utf-8") as f:
                txt = f.read()
        except OSError:
            txt = ""
        ident = next((l[9:] for l in txt.splitlines() if l.startswith("identity=")), "")
        image_done = "image_sha256=" in txt
        out.append(dict(name=name, path=case, image_done=image_done,
                        image_pct=100.0 if image_done else _image_pct(case, ident),
                        report=os.path.exists(os.path.join(*results_dir(case))),
                        recovering=os.path.exists(os.path.join(case, "progress.json")),
                        drops=_drops(case),
                        identity=ident, serial=ident.partition("|")[0],
                        size=int(ident.rpartition("|")[2]) if ident.rpartition("|")[2].isdigit() else None))
    return out


def _drops(case: str) -> int:
    try:
        with open(os.path.join(case, "connection_drops.log"), encoding="utf-8") as f:
            return sum(1 for line in f if line.strip())
    except OSError:
        return 0


def results_dir(case: str) -> tuple[str, str]:
    """(folder, report file) of a case's results. Cases made by version 1.35 and older use Turkish names."""
    legacy = os.path.join(case, "KURTARILAN")
    if os.path.isdir(legacy) and not os.path.isdir(os.path.join(case, "RECOVERED")):
        return legacy, "RAPOR.html"
    return os.path.join(case, "RECOVERED"), "REPORT.html"


RESULT_KINDS = (("photos", "Photos", "Fotograf"), ("video", "Video", "Video"), ("audio", "Audio", "Ses"),
                ("documents", "Documents", "Belge"))
_THUMB_EXT = {".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp"}


def case_results(name: str, max_photos: int = 36) -> dict | None:
    """What a finished case holds, for the results view in the window: counts of personal files by kind, their
    years, and photos spread over the years for a thumbnail grid (paths relative to the results folder)."""
    import csv
    c = next((c for c in list_cases() if c["name"] == name), None)
    if not c:
        return None
    folder, report = results_dir(c["path"])
    legacy = folder.endswith("KURTARILAN")
    sel_name = "SECILMISLER" if legacy else "SELECTED"
    sel = os.path.join(folder, sel_name)
    summ = load_json(os.path.join(sel, "summary.json")) or {}
    kinds = {key: int(summ.get(old if legacy else new, 0) or 0) for key, new, old in RESULT_KINDS}
    camera = sum(int(summ.get(f"{(old if legacy else new)}_{'Kamera' if legacy else 'Camera'}", 0) or 0)
                 for key, new, old in RESULT_KINDS[:2])
    years: dict[str, dict[str, int]] = {}
    photos: list[tuple[str, str]] = []
    size = 0
    lp = os.path.join(sel, "LISTE.csv" if legacy else "LIST.csv")
    try:
        csv.field_size_limit(1 << 30)
        with open(lp, encoding="utf-8", newline="") as f:
            rows = csv.reader(f)
            next(rows, None)
            for row in rows:
                if len(row) < 4:
                    continue
                rel, year = row[0], row[2]
                top = rel.split("/")[0]
                key = next((k for k, new, old in RESULT_KINDS if top == (old if legacy else new)), None)
                size += int(row[3]) if row[3].isdigit() else 0
                if key in ("photos", "video") and year[:4].isdigit():
                    years.setdefault(year[:4], {"photos": 0, "video": 0})[key] += 1
                if key == "photos" and "/Partial/" not in rel and "/Yarim/" not in rel \
                        and os.path.splitext(rel)[1].lower() in _THUMB_EXT:
                    photos.append((year, f"{sel_name}/{rel}"))
    except OSError:
        pass
    pick = photos
    if len(photos) > max_photos:               # spread over the list (sorted by year)
        photos.sort()
        step = len(photos) / max_photos
        pick = [photos[int(i * step)] for i in range(max_photos)]
    return dict(name=name, report=os.path.exists(os.path.join(folder, report)), legacy=legacy, kinds=kinds,
                camera=camera, size=size, years=dict(sorted(years.items())), photos=[p for _y, p in pick],
                carved=bool(os.path.isdir(os.path.join(folder, "KAZINAN" if legacy else "CARVED"))))


def _image_pct(case: str, ident: str) -> float | None:
    """How much of the disk is already copied (from disk.map), for the case list."""
    size = ident.rpartition("|")[2]
    mp = os.path.join(case, "disk.map")
    if not size.isdigit() or not os.path.exists(mp):
        return None
    try:
        m = Mapfile.load(mp, int(size))
        return round(100.0 * m.total("+") / max(int(size), 1), 1)
    except Exception:  # noqa: BLE001 - only a display value
        return None


def _phase(i: int, n: int, label: str) -> None:
    f = getattr(ui(), "phase", None)
    if f:
        f(i, n, label)


def _health_check(d: dict) -> None:
    """A weak disk: a human decides before hours of reading."""
    if d.get("health") == "bad":
        ui().confirm("CONTINUE", _("This disk is weak", "Bu disk zayıf"),
                     _("SMART reports bad or pending sectors. Image it ONCE, carefully, and do nothing else with it. "
                       "If it clicks or gets very slow, press Stop.",
                       "SMART bozuk ya da bekleyen sektör bildiriyor. İmajı BİR KEZ, dikkatle al; başka hiçbir şey "
                       "yapma. Tıklama sesi gelirse ya da çok yavaşlarsa Durdur'a bas."), danger=True)


def _case_name_for(d: dict, st: dict) -> str:
    known = {c["identity"]: c["name"] for c in list_cases(st)}
    if _identity(d) in known:
        ui().say(_("This disk already has a case: {c}. Continuing it.", "Bu diskin zaten bir vakası var: {c}. "
                   "Ondan devam ediliyor.").format(c=known[_identity(d)]))
        return known[_identity(d)]
    default = f"DISK{len(list_cases(st)) + 1:02d}"
    while os.path.exists(os.path.join(st["target_path"], default)):
        default = f"DISK{int(default[4:]) + 1:02d}"
    name = ui().text(_("Name for this disk", "Bu diskin adı"),
                     _("A short name, letters and digits only. The results go to a folder with this name.",
                       "Kısa bir ad, sadece harf ve rakam. Sonuçlar bu adda bir klasöre gider."), default).upper()
    if not name.replace("_", "").isalnum() or len(name) > 32:
        die(_("The name may only contain letters and digits.", "Ad sadece harf ve rakam içerebilir."))
    return name


def cmd_newdisk() -> int:
    """The whole chain for one disk in one go: find it → image → recover. Each part resumes on its own."""
    st = load_state()
    if not st.get("protect"):
        die(_("Turn protection on first.", "Önce korumayı aç."))
    _target_folder_back(st)
    if not st.get("target_path") or not os.path.isdir(st["target_path"]):
        die(_("Prepare the target first.", "Önce hedefi hazırla."))
    _phase(1, 3, _("Find the disk", "Diski bul"))
    found = cmd_source()
    finished = {c["identity"] for c in list_cases(load_state()) if c["image_done"]}
    fresh = [d for d in found if _identity(d) not in finished]
    found = fresh or found                    # an old, already imaged disk still plugged in is not the new one
    if len(found) > 1:
        picked = ui().choose(_("Which disk?", "Hangi disk?"),
                             _("More than one unknown disk is plugged in. Which one do you want to recover?",
                               "Birden çok yabancı disk takılı. Hangisini kurtarmak istiyorsun?"),
                             [(str(d["number"]), disk_label(d)) for d in found])
        found = [d for d in found if str(d["number"]) == picked[0]]
    d = found[0]
    st = load_state()
    known = any(c["identity"] == _identity(d) for c in list_cases(st))
    name = _case_name_for(d, st)
    _health_check(d)
    if not known and d.get("health") != "bad":
        look = ui().choose(_("Take a quick look first?", "Önce hızlıca bakalım mı?"),
                           _("Reads about 1 % of the disk (well under a minute) and tells you how many old files, "
                             "photos and documents it sees and from which years, before hours of imaging. Nothing is "
                             "written to the disk.",
                             "Diskin yaklaşık %1'ini okur (bir dakikadan kısa) ve saatlerce imaj almadan önce kaç eski "
                             "dosya, fotoğraf ve belge gördüğünü, hangi yıllardan olduklarını söyler. Diske hiçbir şey "
                             "yazılmaz."),
                           [("look", _("Yes, look first", "Evet, önce bak")),
                            ("image", _("No, start imaging", "Hayır, imaja başla"))], default="look")
        if look == ["look"]:
            quick_look(d)
            go = ui().choose(_("Image this disk?", "Bu diskin imajı alınsın mı?"),
                             _("Imaging copies the whole disk once; it takes hours.",
                               "İmaj diskin tamamını bir kez kopyalar; saatler sürer."),
                             [("yes", _("Yes, image it", "Evet, imajını al")),
                              ("no", _("No, it is not worth it", "Hayır, değmez"))], default="yes")
            if go != ["yes"]:
                die(_("Stopped before imaging. Nothing was written to the disk; you can unplug it.",
                      "İmajdan önce durduruldu. Diske hiçbir şey yazılmadı; çıkarabilirsin."))
    _phase(2, 3, _("Image", "İmaj"))
    cmd_image(d["number"], st["target_path"], name)
    _phase(3, 3, _("Recover", "Kurtarma"))
    return cmd_recover(os.path.join(st["target_path"], name))


def quick_look(d: dict) -> dict:
    """Read a small sample of the disk (read-only) and say what is on it. See ntfsrecon/preview.py."""
    from ntfsrecon.preview import preview
    ui().say(_("Quick look at disk #{n} (read-only)...", "Disk #{n} hızlıca okunuyor (salt-okunur)...")
             .format(n=d["number"]))
    reader = W.WinDiskReader(d["number"])
    try:
        if reader.size != d["size"]:
            die(_("Size mismatch (Windows {a}, reader {b}). STOP.", "Boyut uyuşmuyor (Windows {a}, okuyucu {b}). DUR.")
                .format(a=d["size"], b=reader.size))
        res = preview(reader.read, reader.size, reader.sector_size, should_stop=stop_event.is_set)
    finally:
        reader.close()
    if stop_event.is_set():
        die(_("Stopped.", "Durduruldu."))
    _save_json(os.path.join(STATE_DIR, "previews", f"{''.join(ch for ch in serial(d) if ch.isalnum()) or 'disk'}"
                            f"_{d['size']}.json"), res)
    k = res["kinds"]
    parts = ", ".join(f"#{p['index']} {p['fs']} {hs(p['size'])}" for p in res["partitions"]) or _("none", "yok")
    ui().say(_("Read {r} of {s}. Partitions: {p}.", "{s} diskten {r} okundu. Bölümler: {p}.")
             .format(r=hs(res["read"]), s=hs(res["size"]), p=parts))
    ui().say(_("File records seen: {n} ({dr} folders, {de} deleted). Photos {ph}, videos {vi}, audio {au}, "
               "documents {do}, other {ot}.",
               "Görülen dosya kaydı: {n} ({dr} klasör, {de} silinmiş). Fotoğraf {ph}, video {vi}, ses {au}, belge "
               "{do}, diğer {ot}.")
             .format(n=res["records"], dr=res["dirs"], de=res["deleted"], ph=k.get("photo", 0), vi=k.get("video", 0),
                     au=k.get("audio", 0), do=k.get("document", 0), ot=k.get("other", 0)))
    if res["years"]:
        ui().say(_("Years of photos, videos and documents: ", "Fotoğraf, video ve belgelerin yılları: ")
                 + ", ".join(f"{y} ({n})" for y, n in res["years"].items()))
    if res["examples"]:
        ui().say(_("For example: ", "Örnekler: ") + ", ".join(
            f"{e['name']}" + (f" ({e['year']})" if e["year"] else "") for e in res["examples"][:8]))
    if res["windows"]:
        ui().say(_("Windows was (or is) installed on it.", "Üzerinde Windows kurulu (ya da kuruluydu)."))
    if res["unreadable"]:
        ui().warn(_("{n} places in the sample could not be read: the disk may be weak. Image it once, carefully.",
                    "Örnekte {n} yer okunamadı: disk zayıf olabilir. İmajını bir kez, dikkatle al.")
                  .format(n=res["unreadable"]))
    if res["zero_fraction"] >= 0.5:
        ui().warn(_("{p:.0f} % of the samples are all zeros: much of the disk was wiped (full format, TRIM on an SSD) "
                    "or never used.",
                    "Örneklerin %{p:.0f}'i tamamen sıfır: diskin büyük kısmı silinmiş (tam format, SSD'de TRIM) ya da hiç "
                    "kullanılmamış.").format(p=res["zero_fraction"] * 100))
    verdict = {"worth": _("Worth imaging: there are files on it.", "İmaj almaya değer: üzerinde dosyalar var."),
               "empty": _("Looks empty: nothing but zeros in the samples.", "Boş görünüyor: örneklerde sıfırdan başka bir şey yok."),
               "unclear": _("Unclear: few file records in the samples. Imaging can still find more.",
                            "Belirsiz: örneklerde az dosya kaydı var. İmaj yine de daha fazlasını bulabilir.")}
    (ui().ok if res["verdict"] == "worth" else ui().warn)(verdict[res["verdict"]])
    return res


def cmd_quick_look() -> dict:
    """The quick look on its own (More tools): find the disk, look, stop."""
    found = cmd_source()
    d = found[0]
    if len(found) > 1:
        picked = ui().choose(_("Which disk?", "Hangi disk?"), "", [(str(x["number"]), disk_label(x)) for x in found])
        d = next(x for x in found if str(x["number"]) == picked[0])
    if d.get("health") == "bad":
        die(_("This disk is weak: no quick look. Image it once, carefully, with 'Recover a new disk'.",
              "Bu disk zayıf: hızlı bakış yapılmaz. 'Yeni disk kurtar' ile bir kez, dikkatle imajını al."))
    return quick_look(d)


def cmd_case_continue(name: str) -> int:
    """Pick up one disk where it stopped: finish the image (its disk must be plugged in), then recover."""
    st = load_state()
    c = next((c for c in list_cases(st) if c["name"] == name), None)
    if not c:
        die(_("No such disk: {n}", "Böyle bir disk yok: {n}").format(n=name))
    if not c["image_done"]:
        if not st.get("protect"):
            die(_("Turn protection on first.", "Önce korumayı aç."))
        _phase(1, 2, _("Image", "İmaj"))
        d = next((x for x in W.list_disks() if _identity(x) == c["identity"]), None)
        if d is None:
            die(_("The disk of {n} (serial {s}) is not plugged in. Plug it in (it is switched off for Windows at "
                  "once), wait 10 seconds and press Continue again.",
                  "{n} diski (seri {s}) takılı değil. Tak (Windows için hemen kapatılır), 10 saniye bekle ve "
                  "yeniden Devam et'e bas.").format(n=name, s=c["serial"] or "?"))
        for g in guard_new_disks(st, W.list_disks()):
            ui().warn(_("Disk #{n} was online: switched off for Windows right away.",
                        "Disk #{n} çevrimiçiydi: Windows için hemen kapatıldı.").format(n=g["number"]))
        _health_check(identify(d["number"]))
        cmd_image(d["number"], st["target_path"], name)
    _phase(2, 2, _("Recover", "Kurtarma"))
    return cmd_recover(c["path"])


def space_text(size: int, free: int, resume: bool = False) -> str:
    """One line about room on the target: the image needs the disk's size, the recovered files about as much again
    (at most). The image is refused when it does not fit; a tight fit for the results is only a warning."""
    need_img = 0 if resume else size + (1 << 30)
    need_all = need_img + size
    if free >= need_all:
        return _("Space: image {i} + recovered files up to about {r}; free {f}. Enough.",
                 "Yer: imaj {i} + kurtarılan dosyalar en fazla yaklaşık {r}; boş {f}. Yeterli.").format(
            i=hs(need_img), r=hs(size), f=hs(free))
    return _("Space: image {i} + recovered files up to about {r}; free {f}. The image fits, but the recovered files "
             "may not: free up space on the target before recovery if it stops for lack of space.",
             "Yer: imaj {i} + kurtarılan dosyalar en fazla yaklaşık {r}; boş {f}. İmaj sığar ama kurtarılan dosyalar "
             "sığmayabilir: kurtarma yer yüzünden durursa hedefte yer aç.").format(i=hs(need_img), r=hs(size),
                                                                                  f=hs(free))


def usb_note(d: dict) -> str:
    """USB enclosures drop the connection and hide SMART far more often than a direct SATA cable."""
    if (d.get("bus") or "").upper() != "USB":
        return ""
    return _("This disk is connected through USB. USB enclosures often drop the connection for a moment and do not "
             "pass SMART health data. Imaging survives drop-offs and resumes, but if you can, connect the disk "
             "directly to a SATA port inside the PC, plugged in while the PC runs and protection is on.",
             "Bu disk USB ile bağlı. USB kutuları bağlantıyı sık sık bir anlığına koparır ve SMART sağlık bilgisini "
             "geçirmez. İmaj kopmalara dayanır ve devam eder, ama mümkünse diski PC'nin içindeki bir SATA girişine "
             "doğrudan bağla (PC çalışırken ve koruma açıkken tak).")


def _count_drop(case: str, reason: str) -> int:
    """Every drop-off is written to the case (connection_drops.log); returns how many there were in all."""
    p = os.path.join(case, "connection_drops.log")
    with open(p, "a", encoding="utf-8") as f:
        f.write(f"{dt.datetime.now().isoformat(timespec='seconds')}\t{reason}\n")
    with open(p, encoding="utf-8") as f:
        return sum(1 for line in f if line.strip())


MAX_DROPS_10MIN = 3      # more USB drop-offs than this in 10 minutes: stop and ask a human
REJOIN_WAIT = 300        # seconds to wait for the same disk to come back after a drop-off


def wait_same_disk(identity: str, timeout: int) -> dict:
    """After a drop-off: wait until the disk with this identity (serial|size) is back, switched off for Windows
    (offline). Anything else (another disk, a different size) is not accepted."""
    t0 = time.time()
    while time.time() - t0 < timeout:
        if stop_event.is_set():
            die(_("Stopped. Start the same step again to resume.", "Durduruldu. Aynı adımla devam edebilirsin."))
        time.sleep(2)
        try:
            disks = W.list_disks()
        except Exception:  # noqa: BLE001 - the storage stack may be busy right after a reset
            continue
        same = [x for x in disks if _identity(x) == identity]
        if len(same) > 1:
            die(_("Two disks with the same identity are attached. STOP.", "Aynı kimlikte iki disk takılı. DUR."))
        if same:
            x = same[0]
            if not x["offline"] or not x["readonly"]:
                W.set_offline_readonly(x["number"])
                continue           # look again once it is offline
            if is_system(x):
                die("STOP: system disk.")
            return x
    die(_("The disk did not come back within {m} minutes. Check the cable/USB, then start the same step again: it "
          "resumes.", "Disk {m} dakika içinde geri gelmedi. Kabloyu/USB'yi kontrol et, sonra aynı adımı yeniden "
          "başlat: kaldığı yerden devam eder.").format(m=timeout // 60))


def cmd_image(disk: int, target: str, case_name: str, yes: bool = False, devam: bool = False) -> str:
    st = load_state()
    d = W.disk_by_number(disk)
    errs = source_checks(d, st)
    if errs:
        die(_("The source is not usable: ", "Kaynak uygun değil: ") + "; ".join(errs))
    target = os.path.abspath(target)
    if d["number"] in W.path_disks(target):
        die(_("The target folder is ON the source disk!", "Hedef klasör KAYNAK diskin üzerinde!"))
    case = os.path.join(target, case_name)
    img, mp, idf = (os.path.join(case, n) for n in ("disk.img", "disk.map", "source_id.txt"))
    resume = os.path.exists(idf)
    if resume:
        with open(idf, encoding="utf-8") as f:
            idtxt = f.read()
        if f"identity={_identity(d)}" not in idtxt:
            die(_("This case folder belongs to ANOTHER disk. Wrong disk or wrong case name. STOP.",
                  "Bu vaka klasörü BAŞKA bir diske ait. Yanlış disk ya da yanlış vaka adı. DUR."))
        if "image_sha256=" in idtxt:
            ui().ok(_("This image is already complete and locked.", "Bu imaj zaten tamamlanmış ve kilitli."))
            return "done"
        if not (os.path.exists(img) and os.path.exists(mp)):
            die(_("disk.img or disk.map is missing in the case folder. Do not try to fix it by hand.",
                  "Vaka klasöründe disk.img ya da disk.map eksik. Elle düzeltmeye çalışma."))
    else:
        if os.path.exists(img) or os.path.exists(mp):
            die(_("An image/map exists without an identity file. Check by hand.",
                  "Kimlik dosyası olmadan imaj/map var. Elle kontrol et."))
        free = W.free_bytes(target)
        if free < d["size"] + (1 << 30):
            die(_("Not enough space on the target: needs {n}, free {f}.",
                  "Hedefte yer yetersiz: gereken {n}, boş {f}.").format(n=hs(d["size"] + (1 << 30)), f=hs(free)))
    space = space_text(d["size"], W.free_bytes(target), resume)
    ui().say(space)
    usb = usb_note(d)
    if usb:
        ui().warn(usb)
    if not yes:
        ui().confirm("IMAGE", _("Start the image", "İmajı başlat"),
                     _("SOURCE: {s}\nTARGET: {t}{r}\n\n{sp}{u}\n\nThe source is only READ; nothing is written to it. "
                       "This takes hours; it can be stopped and resumed.",
                       "KAYNAK: {s}\nHEDEF: {t}{r}\n\n{sp}{u}\n\nKaynak sadece OKUNUR; ona hiçbir şey yazılmaz. "
                       "Saatler sürer; durdurulup kaldığı yerden devam edilebilir.")
                     .format(s=disk_label(d), t=img, r=_("  (resume)", "  (devam)") if resume else "", sp=space,
                             u="\n\n" + usb if usb else ""))
    os.makedirs(case, exist_ok=True)
    reader = W.WinDiskReader(d["number"])
    try:
        if reader.size != d["size"]:
            die(_("Size mismatch (Windows {a}, reader {b}). STOP.", "Boyut uyuşmuyor (Windows {a}, okuyucu {b}). DUR.")
                .format(a=d["size"], b=reader.size))
        if resume:
            m = Mapfile.load(mp, reader.size)
            if m.blocks and m.blocks[0][2] == "+" and m.blocks[0][1] >= (1 << 20):
                with open(img, "rb") as f:
                    if f.read(1 << 20) != reader.read(0, 1 << 20):
                        die(_("The first 1 MiB of the disk differs from the image: not this case's disk. STOP.",
                              "Diskin ilk 1 MiB'ı imajla eşleşmiyor: bu vakanın diski değil. DUR."))
        else:
            with open(idf, "w", encoding="utf-8") as f:
                f.write(f"identity={_identity(d)}\nname={d['name']}\nmodel={d['model']}\nserial={d['serial']}\n"
                        f"pserial={d['pserial']}\nbus={d['bus']}\nsize={d['size']}\nsector={reader.sector_size}\n"
                        f"partition_style={d['style']}\nstarted={dt.datetime.now().isoformat(timespec='seconds')}\n"
                        f"tool=FormatBack Windows imager\n")
            with open(os.path.join(case, "disk_info.json"), "w", encoding="utf-8") as f:
                json.dump(dict(disk=d, smart=W.smart_info(d["number"])), f, indent=1, ensure_ascii=False)
        keep_awake(True)
        confirmed = devam
        drops: list[float] = []
        ui().say(_("Imaging started.", "İmaj başladı."))
        while True:
            im = Imager(reader, img, mp, log=lambda *a, **k: None, rate_log_dir=case,
                        on_progress=lambda f, t: ui().progress(f, t), should_stop=stop_event.is_set)
            res = im.run(confirmed=confirmed, retries=1)
            if res == "stopped":
                die(_("Stopped. Start the same step again to resume where it left off.",
                      "Durduruldu. Aynı adımı yeniden başlatınca kaldığı yerden devam eder."))
            if res == "need_confirm":
                s = Mapfile.load(mp, reader.size).summary()
                with open(os.path.join(case, f"map_after_pass1_{time.strftime('%Y%m%d_%H%M%S')}.txt"), "w",
                          encoding="utf-8") as f:
                    json.dump(s, f, indent=1)
                ui().warn(_("Imaging paused: {r}.", "İmaj durakladı: {r}.").format(r=im.stop_reason))
                ui().confirm("CONTINUE", _("The disk has trouble", "Diskte sorun var"),
                             _("Rescued {a} of {b}; unreadable {c}; not tried yet {d}.\n\nIf you continue, the "
                               "problem areas are read slowly, sector by sector (this stresses the disk). If you "
                               "stop now, you can resume later with the same step.",
                               "Kurtarılan {a} / {b}; okunamayan {c}; henüz denenmemiş {d}.\n\nDevam edersen sorunlu "
                               "bölgeler yavaşça, sektör sektör okunur (disk yorulur). Şimdi durursan aynı adımla "
                               "sonra devam edebilirsin.")
                             .format(a=hs(s["rescued"]), b=hs(s["size"]), c=hs(s["bad"] + s["non_trimmed"]),
                                     d=hs(s["non_tried"])), danger=True)
                confirmed = True
                continue
            if res == "gone":
                now = time.time()
                drops = [t for t in drops if now - t < 600] + [now]
                if len(drops) > MAX_DROPS_10MIN:
                    die(_("The disk dropped off {n} times in 10 minutes ({r}). This can mean the disk itself is "
                          "failing: stopping. Tell your helper before you continue; the same step resumes.",
                          "Disk 10 dakikada {n} kez koptu ({r}). Bu diskin kendisinin bozulduğuna işaret olabilir: "
                          "duruyorum. Devam etmeden önce yardımcına haber ver; aynı adım kaldığı yerden devam eder.")
                        .format(n=len(drops), r=im.stop_reason))
                ui().warn(_("The disk dropped off ({r}). Waiting up to {m} minutes for the SAME disk to come back...",
                            "Disk koptu ({r}). AYNI diskin geri gelmesi {m} dakikaya kadar bekleniyor...")
                          .format(r=im.stop_reason, m=REJOIN_WAIT // 60))
                reader.close()
                d = wait_same_disk(_identity(d), REJOIN_WAIT)
                reader = W.WinDiskReader(d["number"])
                if reader.size != d["size"]:
                    die(_("Size mismatch after reconnect. STOP.", "Yeniden bağlanınca boyut uyuşmuyor. DUR."))
                m = Mapfile.load(mp, reader.size)
                if m.blocks and m.blocks[0][2] == "+" and m.blocks[0][1] >= (1 << 20):
                    with open(img, "rb") as f:
                        if f.read(1 << 20) != reader.read(0, 1 << 20):
                            die(_("After reconnecting, the first 1 MiB differs from the image: not the same disk. STOP.",
                                  "Yeniden bağlanınca ilk 1 MiB imajla eşleşmiyor: aynı disk değil. DUR."))
                ui().ok(_("The same disk is back (#{n}); continuing where it stopped.",
                          "Aynı disk geri geldi (#{n}); kaldığı yerden devam ediliyor.").format(n=d["number"]))
                total = _count_drop(case, im.stop_reason)
                if total >= 3:
                    ui().warn(_("The connection has dropped {n} times while imaging this disk.",
                                "Bu diskin imajı alınırken bağlantı {n} kez koptu.").format(n=total)
                              + (" " + usb_note(d) if usb_note(d) else ""))
                continue
            break
    finally:
        reader.close()
        keep_awake(False)
    s = Mapfile.load(mp, d["size"]).summary()
    ui().progress_done()
    ui().ok(_("Image complete: rescued {a}, unreadable {b} ({n} areas).",
              "İmaj tamam: kurtarılan {a}, okunamayan {b} ({n} bölge).").format(a=hs(s["rescued"]), b=hs(s["bad"]),
                                                                              n=s["bad_areas"]))
    ui().say(_("Computing the image fingerprint (SHA-256)...", "İmajın parmak izi (SHA-256) hesaplanıyor..."))
    h = sha256_file(img, on_progress=lambda f, t: ui().progress(f, t))
    ui().progress_done()
    with open(idf, "a", encoding="utf-8") as f:
        f.write(f"finished={dt.datetime.now().isoformat(timespec='seconds')}\nbad_bytes={s['bad']}\n"
                f"image_sha256={h}\n")
    os.chmod(img, stat.S_IREAD)       # read-only attribute: nothing writes into the image by accident
    os.chmod(mp, stat.S_IREAD)
    ui().ok(_("Image locked. SHA-256 {h}", "İmaj kilitlendi. SHA-256 {h}").format(h=h))
    ui().ok(_("You can unplug the source disk now (it is offline).", "Kaynak diski artık çıkarabilirsin (çevrimdışı)."))
    return "done"


def cmd_image_interactive() -> str:
    st = load_state()
    if not st.get("target_path"):
        die(_("Prepare the target first (step 2).", "Önce hedefi hazırla (2. adım)."))
    disks = W.list_disks()
    cand = [d for d in disks if d["key"] in st.get("sources", []) or not ours(d, st)]
    if not cand:
        die(_("No disk to recover is plugged in (step 3).", "Takılı kurtarılacak disk yok (3. adım)."))
    picked = ui().choose(_("Which disk?", "Hangi disk?"), _("The disk to image (read only).",
                                                           "İmajı alınacak disk (sadece okunur)."),
                         [(str(d["number"]), disk_label(d)) for d in cand])
    d = next(x for x in cand if str(x["number"]) == picked[0])
    known = {c["identity"]: c["name"] for c in list_cases(st)}
    default = known.get(_identity(d)) or f"DISK{len(list_cases(st)) + 1:02d}"
    name = ui().text(_("Case name", "Vaka adı"), _("A short name for this disk (letters/digits)",
                                                   "Bu disk için kısa bir ad (harf/rakam)"), default).upper()
    if not name.replace("_", "").isalnum() or len(name) > 32:
        die(_("The case name may only contain letters and digits.", "Vaka adı sadece harf ve rakam içerebilir."))
    return cmd_image(d["number"], st["target_path"], name)


# ============================================================================================== recover
def find_photorec() -> str | None:
    base = os.path.join(ROOT, "windows", "photorec")
    for dirpath, _dirs, files in os.walk(base):
        for fn in files:
            if fn.lower() in ("photorec_win.exe", "photorec"):
                return os.path.join(dirpath, fn)
    return None


def _kill_tree(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    if os.name == "nt":
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True, creationflags=W.NO_WINDOW)
    else:
        import signal
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except OSError:
            proc.terminate()
    try:
        proc.wait(30)
    except subprocess.TimeoutExpired:
        proc.kill()


import re as _re  # noqa: E402

_PROGRESS_LINE = _re.compile(r"^\s*([\d.]+%|\d+/\d+ )")   # the engine's own carriage-return progress lines


def cmd_recover(case: str, no_carve: bool = False) -> int:
    case = os.path.abspath(case)
    idf = os.path.join(case, "source_id.txt")
    img = os.path.join(case, "disk.img")
    if not os.path.exists(img):
        die(_("No image: {p}", "İmaj yok: {p}").format(p=img))
    with open(idf, encoding="utf-8") as f:
        if "image_sha256=" not in f.read():
            die(_("The image is not complete/locked yet. Finish the image first.",
                  "İmaj tamamlanmamış/kilitlenmemiş. Önce imajı bitir."))
    pr = find_photorec()
    carve = pr is not None and not no_carve
    if pr is None:
        ui().warn(_("PhotoRec not found (windows\\photorec\\...\\photorec_win.exe): carving (files without names) is "
                    "skipped; everything else runs.", "PhotoRec bulunamadı (windows\\photorec\\...\\photorec_win.exe): "
                    "kazıma (adı olmayan dosyalar) atlanacak; geri kalan her şey yapılır."))
    cmd = [sys.executable.replace("pythonw.exe", "python.exe"), "-X", "utf8", "-m", "ntfsrecon", "run", img, case,
           "--include-deleted", "--include-current"]
    cmd += ["--photorec", pr] if carve else ["--no-carve"]
    env = dict(os.environ, PYTHONPATH=TOOLS, PYTHONUNBUFFERED="1")
    ui().say(_("Recovery started (it resumes where it left off).", "Kurtarma başladı (kaldığı yerden devam eder)."))
    keep_awake(True)
    kw = dict(creationflags=W.NO_WINDOW) if os.name == "nt" else dict(start_new_session=True)
    proc = subprocess.Popen(cmd, cwd=TOOLS, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            stdin=subprocess.DEVNULL, **kw)
    import threading
    pj = os.path.join(case, "progress.json")

    def pump():
        buf = b""
        while True:
            ch = proc.stdout.read1(65536) if hasattr(proc.stdout, "read1") else proc.stdout.read(4096)
            if not ch:
                break
            buf += ch
            while True:
                i = min((x for x in (buf.find(b"\n"), buf.find(b"\r")) if x >= 0), default=-1)
                if i < 0:
                    break
                line, buf = buf[:i].decode("utf-8", "replace").rstrip(), buf[i + 1:]
                if line.strip() and not _PROGRESS_LINE.match(line):
                    ui().say(line)
        if buf.strip():
            ui().say(buf.decode("utf-8", "replace"))
    t = threading.Thread(target=pump, daemon=True)
    t.start()
    try:
        while proc.poll() is None:
            if stop_event.is_set():
                _kill_tree(proc)
                die(_("Stopped. Start the same step again to resume.", "Durduruldu. Aynı adımla devam edebilirsin."))
            try:
                with open(pj, encoding="utf-8") as f:
                    p = json.load(f)
                stage, total = p.get("stage") or 0, p.get("stages") or 6
                done, tot = p.get("done") or 0, p.get("total") or 0
                frac = ((stage - 1) + (done / tot if tot else 0)) / total if stage else None
                ui().progress(frac, f"{stage}/{total} · {p.get('detail') or ''}")
            except (OSError, ValueError):
                pass
            time.sleep(1)
    finally:
        keep_awake(False)
        t.join(5)
        ui().progress(None, "")
        ui().progress_done()
    if proc.returncode != 0:
        die(_("Recovery stopped with an error (code {c}). See the log above; the same step resumes.",
              "Kurtarma hata ile durdu (kod {c}). Yukarıdaki kayda bak; aynı adım kaldığı yerden devam eder.")
            .format(c=proc.returncode))
    ui().ok(_("Recovery finished. Open the report.", "Kurtarma bitti. Raporu aç."))
    return 0


def cmd_recover_interactive() -> int:
    cases = [c for c in list_cases() if c["image_done"]]
    if not cases:
        die(_("There is no finished image yet (step 4).", "Henüz bitmiş imaj yok (4. adım)."))
    if len(cases) == 1:
        return cmd_recover(cases[0]["path"])
    picked = ui().choose(_("Which image?", "Hangi imaj?"), "", [(c["path"], c["name"]) for c in cases])
    return cmd_recover(picked[0])


# ============================================================================================== self test
def cmd_selftest(no_carve: bool = False) -> int:
    """End-to-end on THIS PC with a virtual disk: real Windows quick format -> imager -> recovery -> compare with
    the truth. Touches no real disk (the VHD file lives under the target folder)."""
    st = load_state()
    if not st.get("target_path"):
        die(_("Prepare the target first (step 2).", "Önce hedefi hazırla (2. adım)."))
    base = os.path.join(st["target_path"], "TEST")
    vhd = os.path.join(base, "test.vhd")
    ps1 = os.path.join(TOOLS, "fixtures", "windows_make_test_vhd.ps1")
    marker = os.path.join(base, "olusturuldu.txt")
    case = os.path.join(base, "VHDTEST")
    if not os.path.exists(marker):
        import shutil
        if os.path.exists(vhd):
            W.ps(f"Dismount-DiskImage -ImagePath '{vhd}' -ErrorAction SilentlyContinue | Out-Null; 'null'")
            os.chmod(vhd, stat.S_IWRITE)
            os.remove(vhd)
        for fn in ("truth.csv", "ntfsinfo_before.txt", "ntfsinfo_after.txt", "create.txt"):
            if os.path.exists(os.path.join(base, fn)):
                os.remove(os.path.join(base, fn))
        if os.path.isdir(case):
            _rmtree_test(case)
        ui().say(_("1/4 Creating a virtual test disk and QUICK formatting it (5-10 min)...",
                   "1/4 Sanal test diski oluşturuluyor ve HIZLI formatlanıyor (5-10 dk)..."))
        r = subprocess.run(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ps1,
                            "-Dir", base, "-SizeGB", "4", "-NewDataMB", "150"], capture_output=True,
                           creationflags=W.NO_WINDOW)
        for line in _decode_console(r.stdout + r.stderr).splitlines()[-15:]:
            if line.strip() and "percent completed" not in line:
                ui().say("  " + line)
        if r.returncode != 0 or not os.path.exists(vhd) or not os.path.exists(os.path.join(base, "truth.csv")):
            W.ps(f"Dismount-DiskImage -ImagePath '{vhd}' -ErrorAction SilentlyContinue | Out-Null; 'null'")
            die(_("The test disk could not be created.", "Test diski oluşturulamadı."))
        with open(marker, "w", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S"))
    idf = os.path.join(case, "source_id.txt")
    done = os.path.exists(idf) and "image_sha256=" in open(idf, encoding="utf-8").read()
    if not done:
        ui().say(_("2/4 Attaching the virtual disk and imaging it...", "2/4 Sanal disk takılıyor ve imajı alınıyor..."))
        num = W.ps(f"$i = Mount-DiskImage -ImagePath '{vhd}' -NoDriveLetter -PassThru; ($i | Get-Disk).Number | ConvertTo-Json")
        try:
            d = W.disk_by_number(int(num))
            if d["bus"] != "File Backed Virtual":
                die(f"Unexpected disk type: {d['bus']}. STOP.")
            W.set_offline_readonly(d["number"])
            cmd_image(d["number"], base, "VHDTEST", yes=True, devam=True)
        finally:
            W.ps(f"Dismount-DiskImage -ImagePath '{vhd}' | Out-Null; 'null'")
    ui().say(_("3/4 Recovery...", "3/4 Kurtarma..."))
    for old in ("RECOVERED", "recon", "progress.json"):      # always recover the test image from scratch
        p = os.path.join(case, old)
        if os.path.isdir(p):
            _rmtree_test(p)
        elif os.path.exists(p):
            os.remove(p)
    cmd_recover(case, no_carve=no_carve)
    ui().say(_("4/4 Comparing with the truth...", "4/4 Gerçekle karşılaştırma..."))
    res = compare_with_truth(os.path.join(base, "truth.csv"), os.path.join(case, "RECOVERED"))
    with open(os.path.join(base, "selftest_result.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=1, ensure_ascii=False)
    sc = res["status_counts"]
    ui().say(json.dumps({k: v for k, v in res.items() if k != "wrong_ok"}, ensure_ascii=False))
    if res["wrong_ok"]:
        for p in res["wrong_ok"][:20]:
            ui().say("   " + p)
        die(_("TEST FAILED: {n} files with wrong content were called OK!",
              "TEST BAŞARISIZ: içeriği yanlış {n} dosyaya OK denmiş!").format(n=len(res["wrong_ok"])))
    if res["time_mismatch"]:
        die(_("TEST FAILED: {n} files got a wrong date.", "TEST BAŞARISIZ: {n} dosyanın tarihi yanlış.")
            .format(n=res["time_mismatch"]))
    ui().ok(_("TEST PASSED: no wrong OK. {a}/{b} files came back byte for byte; every other one is marked "
              "correctly (wiped {z}, overwritten {o}).",
              "TEST GEÇTİ: yanlış OK yok. {a}/{b} dosya birebir geri geldi; geri gelmeyenlerin hepsi doğru "
              "işaretlendi (silinmiş {z}, üzerine yazılmış {o}).")
            .format(a=res["recovered_exact"], b=res["truth_files"], z=sc.get("ZEROED", 0),
                    o=sc.get("OVERWRITTEN", 0) + sc.get("PARTIAL", 0)))
    if res["recovered_exact"] < res["truth_files"] * 0.5:
        ui().say(_("Note: Windows sent TRIM while formatting this virtual disk and wiped part of the data, hence the "
                   "low rate. What matters: no wiped file was called OK.",
                   "Not: Windows bu sanal diski formatlarken TRIM gönderip verinin bir kısmını sildi; oran bu yüzden "
                   "düşük. Önemli olan: silinen hiçbir dosyaya 'sağlam' denmedi."))
    return 0


def _decode_console(b: bytes) -> str:
    """Windows PowerShell writes in the OEM code page (cp857 on Turkish Windows), not UTF-8."""
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        try:
            import ctypes
            return b.decode(f"cp{ctypes.windll.kernel32.GetOEMCP()}", "replace")
        except Exception:  # noqa: BLE001
            return b.decode("latin-1")


def _rmtree_test(path: str) -> None:
    """Delete the self-test case folder. Its image was locked read-only on purpose: unlock, then delete."""
    import shutil

    def unlock(func, p, _exc):
        os.chmod(p, stat.S_IWRITE)
        func(p)
    shutil.rmtree(path, onerror=unlock)


def compare_with_truth(truth_csv: str, out: str) -> dict:
    """Every OK file must have exactly the content Windows wrote (by path, or anywhere for orphans); OK files
    with a known path must also carry the original modification time."""
    import csv
    from collections import Counter
    with open(truth_csv, encoding="utf-8-sig") as f:
        truth = list(csv.DictReader(f))
    by_path = {t["path"]: t for t in truth}
    shas = {t["sha256"] for t in truth}
    st, wrong_ok, found, exact_path, tbad = Counter(), [], set(), 0, 0
    for fn in sorted(os.listdir(out)):
        if not (fn.startswith("VOL") and fn.endswith("_old.manifest.csv")):
            continue
        tag = fn[:-len(".manifest.csv")]
        with open(os.path.join(out, fn), encoding="utf-8") as f:
            for r in csv.DictReader(f):
                if r.get("is_dir") == "1":
                    continue
                st[r["status"]] += 1
                lp = r.get("orig_path") or r["path"]
                t = by_path.get(lp)
                good = r["sha256"] in shas
                if good:
                    found.add(r["sha256"])
                if t and t["sha256"] == r["sha256"]:
                    exact_path += 1
                if r["status"] == "OK":
                    if (t and t["sha256"] != r["sha256"]) or (not t and not good and not lp.startswith("$DELETED")):
                        wrong_ok.append(lp)
                    elif t and os.name == "nt":
                        s_ = os.stat(os.path.join(out, tag, r["path"]))
                        want_m = dt.datetime.fromisoformat(t["mtime"][:19] + "+00:00").timestamp()
                        if abs(s_.st_mtime - want_m) > 2:
                            tbad += 1
    return dict(truth_files=len(truth), recovered_exact=len(found), exact_path=exact_path,
                status_counts=dict(st), wrong_ok=wrong_ok, time_mismatch=tbad)


# ============================================================================================== secure erase
ERASE_DIR = "ERASE_REPORTS"
ERASE_DIR_LEGACY = "SILME_RAPORLARI"                    # 1.34-1.35


def erase_word(d: dict) -> str | None:
    """The confirmation word belongs to ONE disk: ERASE- + the last 4 letters/digits of its serial."""
    tail = "".join(ch for ch in serial(d).upper() if ch.isalnum())[-4:]
    return f"ERASE-{tail}" if len(tail) == 4 else None


def _protected_numbers(st: dict) -> set[int]:
    """Disk numbers that hold Windows, this program or the target folder (a second, independent check)."""
    out: set[int] = set()
    for path in (os.environ.get("SystemRoot") or "C:\\Windows", HERE, STATE_DIR, st.get("target_path") or ""):
        if not path:
            continue
        try:
            out.update(W.path_disks(path))
        except Exception:  # noqa: BLE001 - a path not under a drive letter
            pass
    return out


def own_disk(d: dict, st: dict) -> bool:
    """One of the person's own disks (recorded when protection was turned on, or given back to Windows), not a
    source."""
    return (d["key"] in st.get("safe", []) or d["key"] in st.get("released", [])) \
        and d["key"] not in st.get("sources", [])


def used_bytes(d: dict) -> int:
    return sum(max((v.get("size") or 0) - (v.get("free") or 0), 0) for v in d.get("volumes", []))


def erase_refusals(d: dict, st: dict, cases: list[dict], protected: set[int], own_ok: bool = False) -> list[str]:
    """Why this disk must NOT be erased (empty list: it may be offered). own_ok: one of the person's own disks
    that Windows has open may still be offered; it is switched off right after its word is typed."""
    r = []
    if is_system(d) or d["number"] in protected:
        r.append(_("it holds Windows, FormatBack or the target", "Windows, FormatBack ya da hedef bu diskte"))
    if (st.get("target_key") and d["key"] == st["target_key"]) or d["key"] in st.get("pool_members", []) \
            or (d.get("bus") or "").lower() == "spaces":
        r.append(_("it is the target / part of the target", "hedef ya da hedefin parçası"))
    own = own_disk(d, st)
    if own and not own_ok:
        r.append(_("it is recorded as one of YOUR disks", "SENİN disklerinden biri olarak kayıtlı"))
    if (not d["offline"] or d["letters"]) and not (own and own_ok):
        r.append(_("Windows has it open (online); protection must switch it off first",
                   "Windows onu açmış (çevrimiçi); önce koruma kapatmalı"))
    if not erase_word(d):
        r.append(_("it has no readable serial number", "okunabilir seri numarası yok"))
    if not d.get("size"):
        r.append(_("its size is unknown", "boyutu bilinmiyor"))
    c = next((c for c in cases if c["identity"] == _identity(d)), None)
    if c and not c["image_done"]:
        r.append(_("its recovery image ({n}) is not finished; finish it first",
                   "kurtarma imajı ({n}) bitmedi; önce onu bitir").format(n=c["name"]))
    return r


DEVICE_FIELDS = ("model", "name", "serial", "pserial", "bus", "media", "size", "lsector", "psector")
_REPORT_NAME = re.compile(r"^(ERASE|SILME)_([A-Za-z0-9]+)_([0-9T]+)(_listing|_ilan)?\.html$")


def _erase_meta_path(spath: str) -> str:
    """Next to an erase's state: the disk's identity and health as they were before it (for the report)."""
    return spath[:-5] + ".meta.json"


def _save_json(path: str, obj) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".tmp", "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=1, ensure_ascii=False)
    os.replace(path + ".tmp", path)


def _erase_report_folder(st: dict) -> str:
    tp = st.get("target_path") or ""
    return os.path.join(tp, ERASE_DIR) if tp and os.path.isdir(tp) else os.path.join(STATE_DIR, ERASE_DIR)


def erase_report_dirs(st: dict) -> list[str]:
    out = []
    for base in (st.get("target_path") or "", STATE_DIR):
        for name in (ERASE_DIR, ERASE_DIR_LEGACY):
            p = os.path.join(base, name) if base else ""
            if p and os.path.isdir(p) and p not in out:
                out.append(p)
    return out


def erase_report_file(st: dict, name: str) -> str | None:
    """The path of a report by its file name, only from the report folders (no other file can be named)."""
    if not _REPORT_NAME.match(name or ""):
        return None
    return next((os.path.join(d, name) for d in erase_report_dirs(st) if os.path.isfile(os.path.join(d, name))), None)


def _erase_states() -> list[str]:
    out = []
    for sub in ("erase", "silme"):
        d = os.path.join(STATE_DIR, sub)
        if os.path.isdir(d):
            out += [os.path.join(d, f) for f in sorted(os.listdir(d))
                    if f.endswith(".json") and not f.endswith(".meta.json")]
    return out


def list_erases(st: dict | None = None) -> list[dict]:
    """Every erase this program ran (finished or not), newest first, with its report files if they exist."""
    from . import eraser as E
    st = load_state() if st is None else st
    reports = [f for d in erase_report_dirs(st) for f in os.listdir(d) if _REPORT_NAME.match(f)]
    out = []
    for p in _erase_states():
        es = load_json(p) or {}
        if "write_pos" not in es and es.get("method") != "nvme-sanitize":
            continue
        ser, _s, size = (es.get("identity") or "").rpartition("|")
        tail = "".join(ch for ch in ser if ch.isalnum())
        mine = sorted(f for f in reports if _REPORT_NAME.match(f).group(2) == tail)
        stamp = "".join(ch for ch in (es.get("finished") or "") if ch.isdigit() or ch == "T")[:15]
        exact = [f for f in mine if _REPORT_NAME.match(f).group(3) in (stamp, stamp[:13])]
        mine = exact or [f for f in mine if _REPORT_NAME.match(f).group(3) <= stamp or not stamp]
        out.append(dict(key=os.path.basename(p)[:-5], serial=ser, size=es.get("size"), status=E.status_of(es),
                        started=es.get("started"), finished=es.get("finished"),
                        report=next((f for f in reversed(mine) if not _REPORT_NAME.match(f).group(4)), None),
                        listing=next((f for f in reversed(mine) if _REPORT_NAME.match(f).group(4)), None)))
    return sorted(out, key=lambda x: x["finished"] or x["started"] or "", reverse=True)


def cmd_erase_report(key: str) -> dict:
    """Write the report of a finished erase again from its saved state (e.g. after the report was deleted)."""
    from . import eraser as E, erase_report as R
    from . import VERSION
    p = next((x for x in _erase_states() if os.path.basename(x)[:-5] == key), None)
    es = load_json(p) if p else None
    if not es or not es.get("finished"):
        die(_("There is no finished erase with that name.", "Bu adla bitmiş bir silme yok."))
    meta = load_json(_erase_meta_path(p)) or {}
    ser, _s, size = es["identity"].rpartition("|")
    d = dict(meta.get("device") or {}, serial=ser, size=int(size) if size.isdigit() else es["size"])
    d.setdefault("lsector", es.get("sector"))
    live = next((x for x in W.list_disks() if _identity(x) == es["identity"]), None) if not meta else None
    if live:                                   # an erase from before v1.37 kept no snapshot: use the disk if it is here
        d.update({k: live.get(k) for k in DEVICE_FIELDS})
    kind = meta.get("kind") or R.media_kind(d)
    summ = E.summary_of(es)
    rep = R.build(d, kind, summ, meta.get("health") or {}, VERSION, meta.get("case"),
                  method=_sanitize_method(es.get("option"), (summ.get("samples") or {}).get("count"))
                  if es.get("method") == "nvme-sanitize" else None)
    if not meta:
        rep["note"] = _("Made again from the saved erase log; the disk's health before the erase was not kept.",
                        "Kayıtlı silme günlüğünden yeniden üretildi; diskin silme öncesi sağlık bilgisi saklanmamıştı.")
    paths = R.write(rep, _erase_report_folder(load_state()))
    ui().ok(_("Report written: {p}", "Rapor yazıldı: {p}").format(p=paths["html"]))
    ui().say(_("For a sales listing (serial partly hidden): {p}", "İlan için (seri kısmen gizli): {p}")
             .format(p=paths["masked"]))
    return paths


def _erase_state_path(d: dict) -> str:
    safe = "".join(ch for ch in serial(d) if ch.isalnum()) or "disk"
    base = os.path.join(STATE_DIR, "erase")
    if not os.path.isdir(base) and os.path.isdir(os.path.join(STATE_DIR, "silme")):
        base = os.path.join(STATE_DIR, "silme")
    return os.path.join(base, f"{safe}_{d['size']}.json")


def cmd_erase() -> str:
    """Erase a disk for selling: one pass of zeros + full read-back, with a report. Typed word per disk."""
    from . import erase_report as R
    from . import VERSION
    st = load_state()
    if not st.get("protect"):
        die(_("Turn protection on first: the disk to erase must be switched off for Windows.",
              "Önce korumayı aç: silinecek disk Windows için kapalı olmalı."))
    _phase(1, 3, _("Choose the disk", "Diski seç"))
    for g in guard_new_disks(st, W.list_disks()):
        ui().warn(_("Disk #{n} was online: switched off for Windows right away.",
                    "Disk #{n} çevrimiçiydi: Windows için hemen kapatıldı.").format(n=g["number"]))
    disks, cases, prot = W.list_disks(), list_cases(st), _protected_numbers(st)
    ok, own = [], set()
    for d in sorted(disks, key=lambda x: x["number"]):
        why = erase_refusals(d, st, cases, prot)
        if not why:
            ok.append(d)
        elif own_disk(d, st) and not erase_refusals(d, st, cases, prot, own_ok=True):
            ok.append(d)
            own.add(d["key"])
        elif not is_system(d):
            ui().say(f"  {disk_label(d)}: " + _("cannot be erased", "silinemez") + " — " + "; ".join(why))
    note = target_note(st)
    if not ok:
        die(_("No disk can be erased. Plug in the disk you want to sell (it is switched off for Windows at once), "
              "wait 10 seconds and start this step again.",
              "Silinebilecek disk yok. Satacağın diski tak (Windows için hemen kapatılır), 10 saniye bekle ve bu "
              "adımı yeniden başlat.") + ("\n" + note if note else ""))
    picked = ui().choose(_("Which disk do you want to erase?", "Hangi diski silmek istiyorsun?"),
                         _("Selecting a disk changes nothing. The next screen shows the details and asks for a "
                           "typed confirmation.", "Disk seçmek hiçbir şeyi değiştirmez. Sonraki ekran ayrıntıları "
                           "gösterir ve yazılı onay ister.") + ("\n\n" + note if note else ""),
                         [(f"{d['number']}|{_identity(d)}", disk_label(d) + (
                             "  ·  " + _("yours, in use, {u} used", "senin, kullanımda, {u} dolu")
                             .format(u=hs(used_bytes(d))) if d["key"] in own else "")) for d in ok])
    num, _sep, ident = picked[0].partition("|")
    d = next((x for x in ok if str(x["number"]) == num and _identity(x) == ident), None)
    if d is None:
        die(_("The disk list changed. Start again.", "Disk listesi değişti. Yeniden başlat."))
    ui().say(f"— {disk_label(d)} · {_('sector', 'sektör')} {d['lsector']}/{d['psector']} · {d['style']}")
    health, numbers = disk_health(d, purpose="erase")
    kind = R.media_kind(d)
    case = next((c for c in cases if c["identity"] == _identity(d)), None)
    spath = _erase_state_path(d)
    resuming = os.path.exists(spath) and not (load_json(spath) or {}).get("finished")
    if health == "bad":
        ui().confirm("CONTINUE", _("This disk is weak", "Bu disk zayıf"),
                     _("SMART reports bad or pending sectors. Erasing may not reach every sector and the disk may "
                       "die during it. Advice: do NOT sell it; destroy it. Continue only to erase as much as "
                       "possible before you destroy it.",
                       "SMART bozuk ya da bekleyen sektör bildiriyor. Silme her sektöre ulaşamayabilir, disk silme "
                       "sırasında ölebilir. Tavsiye: SATMA, kır. Sadece kırmadan önce olabildiğince silmek için "
                       "devam et."), danger=True)
    mine = d["key"] in own
    coverage = {
        "hdd": _("Clear (NIST SP 800-88)", "Clear (NIST SP 800-88)"),
        "ssd": _("Partial for flash: the spare area is not reachable by writing",
                 "Flash için kısmi: yedek alana yazarak ulaşılamaz"),
        "nvme": _("Partial for flash: the spare area is not reachable by writing",
                  "Flash için kısmi: yedek alana yazarak ulaşılamaz"),
    }.get(kind, _("Best possible for this media; no secure-erase command exists",
                  "Bu ortam için mümkün olan en iyisi; güvenli silme komutu yok"))
    copy = (_("Case {n}, image locked", "{n} vakası, imaj kilitli").format(n=case["name"]) if case
            else _("None", "Yok"))
    hours = d["size"] * 2 / (100e6 if kind in ("hdd", "usb_disk", "unknown") else 200e6) / 3600
    word = erase_word(d)
    sanitize = None
    if kind == "nvme" and not resuming:
        sanitize = _offer_sanitize(d)
    rows = disk_rows(d) + [(_("Recovery copy", "Kurtarma kopyası"), copy)]
    if mine:
        rows.append((_("Before erasing", "Silmeden önce"),
                     _("Drive letter removed, disk switched off for Windows", "Sürücü harfi kaldırılır, disk Windows için kapatılır")))
    if sanitize:
        m = "Crypto Erase" if sanitize == "crypto" else "Block Erase"
        rows += [(_("Method", "Yöntem"), _("NVMe Sanitize ({m}), experimental", "NVMe Sanitize ({m}), deneysel").format(m=m)),
                 (_("Level", "Seviye"), "Purge (NIST SP 800-88)"),
                 (_("Duration", "Süre"), _("Seconds to minutes; cannot be stopped", "Saniyeler ile dakikalar; durdurulamaz")),
                 (_("Check", "Kontrol"), _("1024 sample sectors, before and after", "1024 örnek sektör, önce ve sonra"))]
        title = _("Erase disk: NVMe Sanitize", "Diski sil: NVMe Sanitize")
    else:
        rows += [(_("Method", "Yöntem"), _("One pass of zeros, then full read-back", "Tek geçiş sıfır, ardından tam geri okuma")),
                 (_("Level", "Seviye"), coverage),
                 (_("Duration", "Süre"), _("About {h:.1f} h; can be stopped and resumed", "Yaklaşık {h:.1f} saat; durdurulup devam edilebilir")
                  .format(h=max(hours, 0.1)) + (_(" (resuming)", " (devam ediliyor)") if resuming else ""))]
        title = _("Erase disk", "Diski sil")
    ui().confirm(word, title,
                 _("All data on this disk is destroyed. This cannot be undone. The word ends with the last 4 "
                   "characters of this disk's serial number.",
                   "Bu diskteki bütün veri yok edilir. Geri alınamaz. Kelime, bu diskin seri numarasının son 4 "
                   "karakteriyle biter."),
                 danger=True, rows=rows, action=_("Erase disk", "Diski sil"))
    if mine:
        _switch_off_own(d)
    # right before the first write: the same disk, same checks, again (numbers change on replug)
    st, disks = load_state(), W.list_disks()
    d2 = next((x for x in disks if _identity(x) == _identity(d)), None)
    if d2 is None:
        die(_("The disk is gone. Plug it in again and start this step again.",
              "Disk yok oldu. Yeniden tak ve bu adımı yeniden başlat."))
    why = erase_refusals(d2, st, list_cases(st), _protected_numbers(st))
    if why or is_system(d2):
        die(_("Refused: ", "Reddedildi: ") + "; ".join(why or ["system"]))
    if not resuming:
        _archive_erase_state(spath)
    _save_json(_erase_meta_path(spath), dict(device={k: d2.get(k) for k in DEVICE_FIELDS}, kind=kind,
                                             health=numbers, case=case["name"] if case else None))
    if sanitize:
        summ = _sanitize_disk(d2, spath, sanitize)
        rep = R.build(d2, kind, summ, numbers, VERSION, case["name"] if case else None,
                      method=_sanitize_method(sanitize, summ["samples"].get("count")))
    else:
        er = _erase_disk(d2, spath)
        summ = er.summary()
        rep = R.build(d2, kind, summ, numbers, VERSION, case["name"] if case else None)
    paths = R.write(rep, _erase_report_folder(st))
    ui().say(_("Report: {p}", "Rapor: {p}").format(p=paths["html"]))
    ui().say(_("For a sales listing (serial partly hidden): {p}", "İlan için (seri kısmen gizli): {p}")
             .format(p=paths["masked"]))
    if summ["status"] not in ("CLEARED", "PURGED"):
        die(_("NOT fully erased ({s}): {w}", "TAM silinmedi ({s}): {w}")
            .format(s=summ["status"], w=rep["result"]["explanation"]))
    if summ["status"] == "PURGED":
        ui().ok(_("ERASED BY THE DRIVE AND CHECKED: every sample sector changed. {lv}",
                  "DİSKİN KENDİSİ SİLDİ VE KONTROL EDİLDİ: bütün örnek sektörler değişti. {lv}")
                .format(lv=rep["result"]["level"]))
    else:
        ui().ok(_("ERASED AND CHECKED: every sector reads back as zero. {lv}",
                  "SİLİNDİ VE KONTROL EDİLDİ: her sektör sıfır okunuyor. {lv}").format(lv=rep["result"]["level"]))
    ui().say(_("The disk stays switched off here. On another PC it works normally. To use it on THIS PC, press "
               "'Give a disk back to Windows' (it is formatted and gets a letter).",
               "Disk bu PC'de kapalı kalır; başka bir PC'de normal çalışır. BU PC'de kullanmak için 'Diski "
               "Windows'a geri ver'e bas (formatlanır ve harf alır)."))
    return summ["status"]


def _switch_off_own(d: dict) -> None:
    """One of the person's own disks, picked and confirmed for erasing: switch it off for Windows (checked by serial
    and size in the same call) and stop treating it as 'yours', so it is handled like any disk to erase."""
    st = load_state()
    d1 = next((x for x in W.list_disks() if _identity(x) == _identity(d)), None)
    if d1 is None:
        die(_("The disk is gone. Start this step again.", "Disk yok oldu. Bu adımı yeniden başlat."))
    if is_system(d1) or erase_refusals(d1, st, list_cases(st), _protected_numbers(st), own_ok=True):
        die(_("Refused: this disk cannot be erased now.", "Reddedildi: bu disk şu an silinemez."))
    ui().say(_("Switching disk #{n} off for Windows...", "Disk #{n} Windows için kapatılıyor...").format(n=d1["number"]))
    try:
        W.switch_off_checked(d1["number"], serial(d1), d1["size"])
    except Exception as e:  # noqa: BLE001
        die(_("Windows did not let the disk go ({e}). Close programs that use it and try again.",
              "Windows diski bırakmadı ({e}). Onu kullanan programları kapat ve yeniden dene.").format(e=str(e)[-300:]))
    st = load_state()
    st["safe"] = [k for k in st.get("safe", []) if k != d1["key"]]
    st["released"] = [k for k in st.get("released", []) if k != d1["key"]]
    save_state(st)


def _offer_sanitize(d: dict) -> str | None:
    """Ask an NVMe drive which Sanitize actions it supports; offer the best one next to overwriting."""
    from . import nvme as N
    try:
        caps = N.query_sanitize(d["number"])
    except Exception as e:  # noqa: BLE001 - not every driver answers; overwriting still works
        ui().say(_("This NVMe drive did not say whether it supports Sanitize ({e}); erasing by overwriting.",
                   "Bu NVMe disk Sanitize desteğini bildirmedi ({e}); üzerine yazarak silinecek.").format(e=str(e)[:120]))
        return None
    method = N.best_method(caps)
    ui().say(_("NVMe drive {m}: Sanitize Crypto Erase {c}, Block Erase {b}.",
               "NVMe disk {m}: Sanitize Crypto Erase {c}, Block Erase {b}.")
             .format(m=caps.get("model") or "?", c=_("yes", "var") if caps.get("crypto") else _("no", "yok"),
                     b=_("yes", "var") if caps.get("block") else _("no", "yok")))
    if not method:
        return None
    pick = ui().choose(_("How should this NVMe drive be erased?", "Bu NVMe disk nasıl silinsin?"),
                       _("Sanitize: the drive erases all flash including the spare area (Purge). Experimental "
                         "in FormatBack.\nOverwrite: zeros and full read-back (Clear, partial for flash). Tested.",
                         "Sanitize: disk, yedek alan dahil bütün flash'ı kendisi siler (Purge). FormatBack'te "
                         "deneysel.\nÜzerine yazma: sıfır ve tam geri okuma (Clear, flash için kısmi). Denenmiş."),
                       [("overwrite", _("Overwrite with zeros", "Sıfırla üzerine yaz")),
                        ("sanitize", _("NVMe Sanitize ({m}), experimental", "NVMe Sanitize ({m}), deneysel")
                         .format(m="Crypto Erase" if method == "crypto" else "Block Erase"))])
    return method if pick == ["sanitize"] else None


def _sanitize_disk(d: dict, spath: str, method: str) -> dict:
    """NVMe Sanitize with a before/after comparison of sample sectors. Returns the summary for the report."""
    import hashlib
    import random as _random
    from . import eraser as E, nvme as N
    n = d["number"]
    t0 = time.time()
    now = dt.datetime.now()
    es = dict(version=1, method="nvme-sanitize", option=method, identity=_identity(d), size=d["size"],
              started=now.isoformat(timespec="seconds"),
              started_utc=dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), finished=None, status=None)
    _save_json(spath, es)
    keep_awake(True)
    dev = None

    def sample(dev, secs):
        out = {}
        for s in secs:
            try:
                b = dev.read(s * dev.sector_size, dev.sector_size)
            except E.DiskIOError as e:
                if e.kind != "bad":
                    raise
                out[s] = None
                continue
            out[s] = (hashlib.sha256(b).hexdigest()[:16], b.count(0) != len(b))
        return out
    try:
        E.set_writable(n, True)
        dev = E.open_writer(n)
        if dev.size != d["size"]:
            die(_("Size mismatch (Windows {a}, disk {b}). STOP.", "Boyut uyuşmuyor (Windows {a}, disk {b}). DUR.")
                .format(a=d["size"], b=dev.size))
        nsec = dev.size // dev.sector_size
        rnd = _random.Random(_identity(d))
        secs = sorted({0, nsec - 1} | {rnd.randrange(nsec) for _i in range(min(E.SAMPLES, nsec) - 2)})
        _phase(1, 3, _("Read and mark samples", "Örnekleri oku ve işaretle"))
        before = sample(dev, secs)
        ss = dev.sector_size
        # a mark that only this run can have, in every sample sector: afterwards each one must be gone, so the
        # check does not depend on how much data the disk held before
        seed = f"{_identity(d)}|{es['started_utc']}".encode()
        marks = {}
        for sec in secs:
            pat = (hashlib.sha256(seed + str(sec).encode()).digest() * (ss // 32 + 1))[:ss]
            dev.write(sec * ss, pat)
            marks[sec] = hashlib.sha256(pat).hexdigest()[:16]
        marked = sample(dev, secs)
        bad = sum(1 for sec in secs if not marked.get(sec) or marked[sec][0] != marks[sec])
        if bad:
            die(_("{n} sample sectors did not keep their test mark. Sanitize was NOT started.",
                  "{n} örnek sektör test işaretini tutmadı. Sanitize BAŞLATILMADI.").format(n=bad))
        dev.close()
        dev = None
        _phase(2, 3, _("The drive erases itself", "Disk kendini siliyor"))
        ui().progress(None, _("Sanitize running inside the drive; this cannot be stopped...",
                              "Sanitize diskin içinde çalışıyor; durdurulamaz..."))
        try:
            N.sanitize(n, method, timeout=4 * 3600)
        except OSError as e:
            die(_("The drive or Windows refused Sanitize ({e}). Nothing was erased by it; you can erase by "
                  "overwriting instead.", "Disk ya da Windows Sanitize'ı reddetti ({e}). Onunla hiçbir şey silinmedi; "
                  "bunun yerine üzerine yazarak silebilirsin.").format(e=e))
        log = _sanitize_log_wait(n)
        _phase(3, 3, _("Check", "Kontrol"))
        dev = E.open_writer(n)
        after = sample(dev, secs)
    finally:
        if dev is not None:
            dev.close()
        try:
            W.set_offline_readonly(n)
        except Exception as e:  # noqa: BLE001
            ui().warn(_("Could not set the disk read-only again: {e}", "Disk yeniden salt-okunur yapılamadı: {e}")
                      .format(e=e))
        keep_awake(False)
    ui().progress_done()
    same = sum(1 for s in secs if after.get(s) and after[s][0] == marks[s])       # the mark survived: not erased
    unread = sum(1 for s in secs if after.get(s) is None)
    changed = len(secs) - same - unread
    with_data = sum(1 for s in secs if before.get(s) and before[s][1])
    log_ok = log.get("ok", True) if log.get("available") else True
    status = E.PURGED if not same and not unread and log_ok else E.FAILED
    fin = dt.datetime.now()
    summ = dict(status=status, size=d["size"], sector=ss, started=es["started"], started_utc=es["started_utc"],
                finished=fin.isoformat(timespec="seconds"),
                finished_utc=dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                seconds=round(time.time() - t0), resumes=0, written=0, by_drive=True, sanitize_log=log,
                write_error_bytes=0, write_errors=[],
                verified=len(secs) * ss, nonzero_bytes=same * ss, nonzero=[[s * ss, ss] for s in secs
                                                                         if after.get(s) and after[s][0] == marks[s]][:200],
                unreadable_bytes=unread * ss, unreadable=[[s * ss, ss] for s in secs if after.get(s) is None][:200],
                samples=dict(count=len(secs), with_data=with_data, unreadable=sum(1 for s in secs if before.get(s) is None),
                             marked=len(secs), changed=changed, unchanged_with_data=same))
    es.update(finished=summ["finished"], finished_utc=summ["finished_utc"], status=status, summary=summ)
    _save_json(spath, es)
    return summ


def _sanitize_method(option: str, count) -> dict:
    """How an NVMe Sanitize erase is described in its report (also when the report is made again later)."""
    return dict(
        technique=_("NVMe Sanitize ({m}), carried out by the drive's own controller",
                    "NVMe Sanitize ({m}), diskin kendi denetleyicisi tarafından").format(
            m="Crypto Erase" if option == "crypto" else "Block Erase"),
        passes=None, pattern=None,
        verification=_("{n} sample sectors given a unique test mark before; every mark must be gone afterwards. "
                       "The drive's sanitize log is read when Windows passes it through.",
                       "{n} örnek sektöre önceden benzersiz bir test işareti yazıldı; sonra her işaret gitmiş olmalı. "
                       "Windows izin verirse diskin sanitize kaydı da okunur.").format(n=count))


def _archive_erase_state(spath: str) -> None:
    """A disk erased again: keep the earlier finished erase under its own name, so the list and its report stay."""
    old = load_json(spath) or {}
    if not old.get("finished"):
        return
    stamp = "".join(ch for ch in old["finished"] if ch.isdigit() or ch == "T")[:15]
    base = spath[:-5] + "_" + stamp
    for src, dst in ((spath, base + ".json"), (_erase_meta_path(spath), base + ".meta.json")):
        if os.path.exists(src) and not os.path.exists(dst):
            os.replace(src, dst)


def _sanitize_log_wait(n: int, limit: float = 4 * 3600) -> dict:
    """The drive's own Sanitize Status log after the call returned; waits while it says 'in progress'. Windows may
    not pass this log page through: then {'available': False}."""
    from . import nvme as N
    t0 = time.time()
    while True:
        try:
            log = N.query_sanitize_status(n)
        except Exception as e:  # noqa: BLE001
            ui().say(_("The drive's sanitize log is not available through Windows ({e}).",
                       "Diskin sanitize kaydı Windows üzerinden okunamıyor ({e}).").format(e=str(e)[:100]))
            return dict(available=False)
        if log["code"] != 2 or time.time() - t0 > limit:
            ui().say(_("Drive's sanitize log: {s}; global data erased: {g}.",
                       "Diskin sanitize kaydı: {s}; bütün veri silindi bayrağı: {g}.")
                     .format(s=log["state"], g=_("yes", "evet") if log["global_data_erased"] else _("no", "hayır")))
            return dict(available=True, **log)
        ui().progress(log["progress"] / 65536, _("Sanitize in the drive: {p:.0f} %", "Diskte sanitize: %{p:.0f}")
                      .format(p=log["progress"] / 655.36))
        time.sleep(2)


def _erase_disk(d: dict, spath: str, identity: str | None = None):
    """Clear the read-only flag, write zeros and read back, set the flag again. Returns the Eraser."""
    from . import eraser as E
    n = d["number"]
    keep_awake(True)
    dev = None
    er = None
    try:
        E.set_writable(n, True)
        dev = E.open_writer(n)
        if dev.size != d["size"]:
            die(_("Size mismatch (Windows {a}, disk {b}). STOP.", "Boyut uyuşmuyor (Windows {a}, disk {b}). DUR.")
                .format(a=d["size"], b=dev.size))
        er = E.Eraser(dev, spath, identity or _identity(d), on_progress=lambda f, t: ui().progress(f, t),
                      on_phase=lambda i, label: _phase(i, 3, label), should_stop=stop_event.is_set)
        if er.st["resumes"]:
            ui().say(_("Resuming: written {a}, checked {b}.", "Devam: yazılan {a}, kontrol edilen {b}.")
                     .format(a=hs(er.st["write_pos"]), b=hs(er.st["verify_pos"])))
        ui().say(_("Erasing started.", "Silme başladı."))
        confirmed = False
        while True:
            res = er.run(confirmed=confirmed)
            if res == "need_confirm":
                ui().warn(_("Some sectors could not be written.", "Bazı sektörlere yazılamadı."))
                ui().confirm("CONTINUE", _("The disk cannot be erased completely", "Disk tamamen silinemiyor"),
                             _("{n} could not be written. This disk must NOT be sold: destroy it. If you continue, "
                               "the rest is still erased and the report says PARTIAL.",
                               "{n} yazılamadı. Bu disk SATILMAMALI: kır. Devam edersen geri kalanı yine silinir ve "
                               "rapor KISMİ der.").format(n=hs(E._total(er.st["write_errors"]))), danger=True)
                confirmed = True
                continue
            if res == "failing":
                die(_("Too many sectors cannot be written: the disk is dying. Destroy it; do not sell it.",
                      "Çok fazla sektöre yazılamıyor: disk ölüyor. Kır; satma."))
            if res == "gone":
                die(_("The disk dropped off. Plug it in again and start this step: it resumes where it stopped.",
                      "Disk koptu. Yeniden tak ve bu adımı başlat: kaldığı yerden devam eder."))
            if res == "stopped":
                die(_("Stopped. Start the same step again to resume where it left off.",
                      "Durduruldu. Aynı adımı yeniden başlatınca kaldığı yerden devam eder."))
            break
    finally:
        if dev is not None:
            dev.close()
        try:
            W.set_offline_readonly(n)
        except Exception as e:  # noqa: BLE001
            ui().warn(_("Could not set the disk read-only again: {e}", "Disk yeniden salt-okunur yapılamadı: {e}")
                      .format(e=e))
        keep_awake(False)
    ui().progress_done()
    return er


# ============================================================================================== give back
def release_kind(d: dict, st: dict, cases: list[dict], protected: set[int] | None = None) -> tuple[str | None, list[str]]:
    """May this disk be handed back to Windows? ('erased' | 'imaged' | None, reasons when None). Only disks whose
    data is gone for good (a finished erase) or safe in a locked image: a disk still to recover never is."""
    r = []
    if is_system(d) or (protected and d["number"] in protected):
        r.append(_("it holds Windows, FormatBack or the target", "Windows, FormatBack ya da hedef bu diskte"))
    if (st.get("target_key") and d["key"] == st["target_key"]) or d["key"] in st.get("pool_members", []) \
            or (d.get("bus") or "").lower() == "spaces":
        r.append(_("it is the target / part of the target", "hedef ya da hedefin parçası"))
    if not (d.get("serial") or "").strip():
        r.append(_("it has no readable serial number", "okunabilir seri numarası yok"))
    if r:
        return None, r
    er = load_json(_erase_state_path(d)) or {}
    if er.get("finished") and er.get("identity") in (None, _identity(d)):
        return "erased", []
    c = next((c for c in cases if c["identity"] == _identity(d)), None)
    if c and c["image_done"]:
        return "imaged", []
    if c:
        return None, [_("its recovery image ({n}) is not finished", "kurtarma imajı ({n}) bitmedi").format(n=c["name"])]
    return None, [_("it was neither recovered nor erased here (it may be a disk to recover)",
                    "burada ne kurtarıldı ne silindi (kurtarılacak bir disk olabilir)")]


def _size_label(n: int) -> str:
    for unit, v in (("TB", 1e12), ("GB", 1e9)):
        if n >= v * 0.95:
            x = n / v
            return f"{x:.0f}{unit}" if x >= 10 or abs(x - round(x)) < 0.05 else f"{x:.1f}{unit}"
    return f"{n // 1_000_000}MB"


def _give_back(d: dict) -> None:
    """Switch one disk on for Windows for good: online, writable, a letter (formatted if erased), and recorded so
    protection leaves it alone from now on."""
    st = load_state()
    kind, why = release_kind(d, st, list_cases(st), _protected_numbers(st))
    if not kind:
        die(_("Refused: ", "Reddedildi: ") + "; ".join(why))
    fmt = kind == "erased" and (d.get("style") or "").upper() in ("RAW", "")
    free = W.free_letters()
    if not free:
        die(_("No free drive letter is left.", "Boş sürücü harfi kalmadı."))
    has_letter = [v for v in d.get("volumes", []) if v.get("letter")]
    letter = None
    if fmt or not has_letter:
        letter = ui().choose(_("Which drive letter?", "Hangi sürücü harfi olsun?"),
                             _("Disk #{n} will appear in Windows under this letter.",
                               "Disk #{n} Windows'ta bu harfle görünecek.").format(n=d["number"]),
                             [(c, f"{c}:") for c in free], default=free[0])[0]
    label = f"{(d.get('model') or d.get('name') or 'Disk').split()[0][:20]} {_size_label(d['size'])}"
    if fmt:
        label = ui().text(_("Name of the drive", "Sürücünün adı"),
                          _("The name Windows shows next to {l}: (at most 32 letters)",
                            "Windows'ta {l}: yanında görünecek ad (en çok 32 harf)").format(l=letter), label)
        label = "".join(ch for ch in label if ch.isalnum() or ch in " -_").strip()[:32] or "DISK"
    rows = disk_rows(d) + [
        (_("State", "Durum"), _("Securely erased", "Güvenli silindi") if kind == "erased" else _("Image finished", "İmajı bitti")),
        (_("Drive letter", "Sürücü harfi"), (letter + ":") if letter else _("as before", "önceki gibi")),
        (_("Format", "Biçimlendirme"), _("NTFS, one partition, named '{l}'", "NTFS, tek bölüm, adı '{l}'").format(l=label)
         if fmt else _("No; existing partitions are kept", "Hayır; mevcut bölümler korunur")),
        (_("Protection", "Koruma"), _("Leaves this disk alone from now on", "Bundan sonra bu diske dokunmaz"))]
    ui().confirm("RELEASE", _("Give disk back to Windows", "Diski Windows'a geri ver"),
                 _("The disk is switched on for Windows and becomes writable.",
                   "Disk Windows için açılır ve yazılabilir olur."),
                 danger=bool(fmt), rows=rows, action=_("Give back", "Geri ver"))
    st = load_state()
    st["released"] = sorted(set(st.get("released", [])) | {d["key"]})
    st["sources"] = [k for k in st.get("sources", []) if k != d["key"]]
    save_state(st)              # first: the disk watcher must not switch it off again in the middle
    try:
        W.give_back(d["number"], serial(d), d["size"], fmt=fmt, label=label, letter=letter)
    except Exception as e:  # noqa: BLE001
        die(_("Windows did not take the disk back: {e}", "Windows diski geri almadı: {e}").format(e=str(e)[-300:]))
    d2 = next((x for x in W.list_disks() if _identity(x) == _identity(d)), None)
    letters = ", ".join(x + ":" for x in (d2 or {}).get("letters", []))
    ui().ok(_("Disk #{n} is back in Windows{l}. FormatBack will not switch it off again.",
              "Disk #{n} Windows'a geri verildi{l}. FormatBack onu bir daha kapatmaz.")
            .format(n=d["number"], l=f" ({letters})" if letters else ""))


def cmd_release() -> None:
    """The way back to normal use: an erased disk (to use or sell) or one whose image is locked."""
    st = load_state()
    disks, cases, prot = W.list_disks(), list_cases(st), _protected_numbers(st)
    ok = []
    for d in sorted(disks, key=lambda x: x["number"]):
        if is_system(d) or not (d["offline"] or d["readonly"]):
            continue
        kind, why = release_kind(d, st, cases, prot)
        if kind:
            ok.append(d)
        else:
            ui().say(f"  {disk_label(d)}: " + _("stays switched off", "kapalı kalıyor") + " — " + "; ".join(why))
    if not ok:
        note = target_note(st)
        die(_("No switched-off disk can be given back. Only erased disks and disks whose image is finished can.",
              "Geri verilebilecek kapalı disk yok. Sadece silinmiş diskler ve imajı bitmiş diskler geri verilir.")
            + ("\n" + note if note else ""))
    picked = ui().choose(_("Which disk should Windows get back?", "Hangi diski Windows'a geri vereyim?"),
                         _("Selecting a disk changes nothing. The next screens ask for a drive letter and a typed "
                           "confirmation.", "Disk seçmek hiçbir şeyi değiştirmez. Sonraki ekranlar sürücü harfini ve "
                           "yazılı onayı ister."),
                         [(_identity(d), disk_label(d) + "  ·  " + (_("erased", "silinmiş") if release_kind(
                             d, st, cases, prot)[0] == "erased" else _("image finished", "imajı bitmiş")))
                          for d in ok])
    d = next((x for x in W.list_disks() if _identity(x) == picked[0]), None)
    if d is None:
        die(_("The disk is gone. Plug it in again and start this step again.",
              "Disk yok oldu. Yeniden tak ve bu adımı yeniden başlat."))
    _give_back(d)


def bring_back_released(st: dict, disks: list[dict], tried: set[str]) -> list[dict]:
    """A disk handed back earlier is plugged in again and Windows kept it offline (SAN policy): switch it on.
    Once per appearance, never the system disk, never a disk that is a source again."""
    acted = []
    present = {d["key"] for d in disks}
    tried &= present
    for d in disks:
        if d["key"] not in st.get("released", []) or d["key"] in tried or is_system(d):
            continue
        if d["key"] in st.get("sources", []) or not (d["offline"] or d["readonly"]):
            continue
        tried.add(d["key"])
        W.give_back(d["number"], serial(d), d["size"], fmt=False)
        acted.append(d)
    return acted


def vhd_footer(size: int) -> bytes:
    """Footer of a FIXED VHD (Microsoft Virtual Hard Disk Image Format Specification): the data comes first."""
    import struct
    import uuid
    sectors = min(size // 512, 65535 * 16 * 255)
    if sectors >= 65535 * 16 * 63:
        spt, heads = 255, 16
        cth = sectors // spt
    else:
        spt = 17
        cth = sectors // spt
        heads = max((cth + 1023) // 1024, 4)
        if cth >= heads * 1024 or heads > 16:
            spt, heads = 31, 16
            cth = sectors // spt
        if cth >= heads * 1024:
            spt, heads = 63, 16
            cth = sectors // spt
    cyl = cth // heads
    ts = int(time.time()) - 946684800                     # seconds since 2000-01-01
    f = bytearray(struct.pack(">8sIIQI4sIIQQHBBII16sB", b"conectix", 2, 0x00010000, 0xFFFFFFFFFFFFFFFF, ts,
                              b"dsav", 0x00010000, 0x5769326B, size, size, cyl, heads, spt, 2, 0,
                              uuid.uuid4().bytes, 0))
    f += bytes(512 - len(f))
    cs = (~sum(f)) & 0xFFFFFFFF
    f[64:68] = cs.to_bytes(4, "big")
    return bytes(f)


def cmd_erase_selftest() -> int:
    """The real Windows write path on a throw-away 64 MiB virtual disk (VHD): fill it with random data, erase it
    with the same code as a real disk, then check the VHD file itself. Touches no real disk; no SIL word needed
    because the disk is our own fresh VHD file."""
    import random as _random
    st = load_state()
    base = os.path.join(st["target_path"] if st.get("target_path") and os.path.isdir(st["target_path"]) else STATE_DIR,
                        "TEST", "ERASE")
    vhd, spath = os.path.join(base, "erase_test.vhd"), os.path.join(base, "erase_test.json")
    size = 64 << 20
    os.makedirs(base, exist_ok=True)
    W.ps(f"Dismount-DiskImage -ImagePath '{vhd}' -ErrorAction SilentlyContinue | Out-Null; 'null'")
    for p in (vhd, spath):
        if os.path.exists(p):
            os.chmod(p, stat.S_IWRITE)
            os.remove(p)
    _phase(1, 3, _("Make a virtual test disk", "Sanal test diski oluştur"))
    footer = vhd_footer(size)
    with open(vhd, "wb") as f:                        # fixed VHD: random data, then the 512-byte footer
        rnd = _random.Random(7)
        for _off in range(0, size, 4 << 20):
            f.write(rnd.randbytes(4 << 20))
        f.write(footer)
    num = W.ps(f"$i = Mount-DiskImage -ImagePath '{vhd}' -NoDriveLetter -PassThru; ($i | Get-Disk).Number | ConvertTo-Json")
    try:
        d = W.disk_by_number(int(num))
        if d["bus"] != "File Backed Virtual" or d["size"] != size or is_system(d):
            die(f"Unexpected test disk: {d['bus']} {d['size']}. STOP.")
        W.set_offline_readonly(d["number"])
        d = W.disk_by_number(int(num))
        er = _erase_disk(d, spath, identity=f"VHDTEST|{size}")
    finally:
        W.ps(f"Dismount-DiskImage -ImagePath '{vhd}' | Out-Null; 'null'")
    with open(vhd, "rb") as f:
        data, foot = f.read(size), f.read(512)
    zero = data.count(0) == len(data)
    s = er.summary()
    ui().say(json.dumps(dict(status=s["status"], written=s["written"], verified=s["verified"],
                             samples=s["samples"], file_all_zero=zero, footer_ok=foot == footer)))
    if s["status"] != "CLEARED" or not zero or foot != footer:
        die(_("ERASE TEST FAILED: the virtual disk is not all zeros (or the report says otherwise).",
              "SİLME TESTİ BAŞARISIZ: sanal disk tamamen sıfır değil (ya da rapor başka diyor)."))
    os.remove(vhd)
    ui().ok(_("ERASE TEST PASSED: Windows let FormatBack write every sector; the virtual disk file is all zeros.",
              "SİLME TESTİ GEÇTİ: Windows her sektöre yazmaya izin verdi; sanal disk dosyası tamamen sıfır."))
    return 0


def load_json(path: str):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None
