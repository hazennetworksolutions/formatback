"""CLI:  python3 -m ntfsrecon {run,scan,analyze,tree,extract,carve,validate,report} ..."""
from __future__ import annotations

import argparse
import json
import os
import sys
import time

from . import __version__
from .i18n import L


def _say(msg: str) -> None:
    print(f"\n[{time.strftime('%H:%M:%S')}] ===== {msg}", file=sys.stderr, flush=True)


def run_all(image: str, work: str, carve_files: bool = True, include_deleted: bool = False,
            photorec: str = "photorec", include_current: bool = False) -> int:
    """Full pipeline with resume and progress.json for the UI."""
    from . import progress
    progress.configure(os.path.join(work, "progress.json"))
    try:
        return _run_all(image, work, carve_files, include_deleted, photorec, progress, include_current)
    except BaseException as e:  # noqa: BLE001 - record any failure (incl. Ctrl+C) for the UI, then re-raise
        progress.finish(ok=False, error=f"{type(e).__name__}: {e}")
        raise


def _run_all(image, work, carve_files, include_deleted, photorec, progress, include_current=False) -> int:
    """WORK/recon = case dir, WORK/RECOVERED = output."""
    from .scan import meta_get, open_case
    case = os.path.join(work, "recon")
    out = os.path.join(work, "RECOVERED")
    if os.path.isdir(os.path.join(work, "KURTARILAN")):
        # made by DiskSaver 1.35 or older (Turkish folder names): its results stay readable, but resuming it here
        # would start over in a second folder
        raise SystemExit(L("This case was recovered by an older version (folder KURTARILAN). Its results are complete "
                           "and stay where they are; to recover it again, move that folder away first.",
                           "Bu vaka eski bir sürümle kurtarılmış (KURTARILAN klasörü). Sonuçları tam ve yerinde "
                           "duruyor; yeniden kurtarmak için önce o klasörü başka yere taşı."))
    os.makedirs(case, exist_ok=True)
    os.makedirs(out, exist_ok=True)
    t0 = time.time()

    db = open_case(case)
    scanned = meta_get(db, "scan_complete") == "1"
    db.close()
    if scanned:
        progress.stage(1, L("already done", "daha önce tamamlanmış"))
        _say(L("1/6 Scan: already done, skipping", "1/6 Tarama: daha önce tamamlanmış, atlanıyor"))
    else:
        progress.stage(1)
        _say(L("1/6 Scan (reading the whole image; if it stops, run the same command again to continue)",
               "1/6 Tarama (imaj baştan sona okunuyor; yarıda kalırsa aynı komutla devam eder)"))
        from .scan import scan
        scan(image, case)

    analyzed = os.path.join(case, ".analyze_done")
    if os.path.exists(analyzed) and os.path.exists(os.path.join(case, "analysis.json")):
        progress.stage(2, L("already done", "daha önce tamamlanmış"))
        _say(L("2/6 Analysis: already done, skipping", "2/6 Analiz: daha önce tamamlanmış, atlanıyor"))
    else:
        progress.stage(2, L("looking for volumes and geometry", "birimler ve geometri aranıyor"))
        _say(L("2/6 Analysis (volumes, geometry, space used by the new file system)",
               "2/6 Analiz (birimler, geometri, yeni dosya sisteminin kapladığı alan)"))
        from .analyze import analyze
        analyze(case)
        with open(analyzed, "w") as f:
            f.write(time.strftime("%Y-%m-%dT%H:%M:%S"))

    done_marker = os.path.join(out, ".extract_done")
    if os.path.exists(done_marker):
        progress.stage(3, L("already done", "daha önce tamamlanmış"))
        _say(L("3/6 Extracting files: already done, skipping", "3/6 Dosya çıkarma: daha önce tamamlanmış, atlanıyor"))
    else:
        resume = any(n.endswith(".manifest.csv") and n.startswith("VOL") for n in os.listdir(out))
        progress.stage(3)
        _say(L("3/6 Writing files with their names and folders", "3/6 Dosyalar adları ve klasörleriyle yazılıyor")
             + (L(" (resuming)", " (kaldığı yerden)") if resume else ""))
        from .extract import extract
        extract(case, out, include_deleted=include_deleted, resume=resume, include_current=include_current)
        with open(done_marker, "w") as f:
            f.write(time.strftime("%Y-%m-%dT%H:%M:%S"))

    # files carved so far (also by an interrupted earlier run) may already locate guessed old volumes
    _regeom_step(case, out, include_deleted)

    if carve_files:
        progress.stage(4)
        _say(L("4/6 Carving: searching file contents for files whose name/record is lost (PhotoRec)",
               "4/6 Kazıma: adı/kaydı kaybolmuş dosyalar içerikten aranıyor (PhotoRec)"))
        from .carve import CarveError, carve
        try:
            carve(case, out, photorec=photorec, resume=True)
        except CarveError as e:
            print(L(f"ERROR (carving): {e}", f"HATA (kazıma): {e}"), file=sys.stderr)
            raise
    else:
        progress.stage(4, L("skipped", "atlandı"))
        _say(L("4/6 Carving: skipped (--no-carve)", "4/6 Kazıma: atlandı (--no-carve)"))

    progress.stage(5)
    _say(L("5/6 Checking: can the files be opened, are they damaged?", "5/6 Doğrulama: dosyalar açılabilir mi, bozuk mu"))
    from .validate import validate
    _regeom_step(case, out, include_deleted)      # again, with everything the carving found

    from .restatus import restatus
    restatus(out, log=lambda m: print(m, file=sys.stderr))   # current trust rules also for earlier runs
    validate(out)
    from .videofix import videofix
    _say(L("5/6 Videos without an index: looking for their index elsewhere on the disk",
           "5/6 İndeksi eksik videolar: indeksleri diskin başka yerinde aranıyor"))
    try:
        videofix(case, out, log=lambda m: print(m, file=sys.stderr))
    except Exception as e:  # noqa: BLE001 - an extra step must not cost the report
        print(L(f"WARNING (video repair): {type(e).__name__}: {e}",
                f"UYARI (video onarımı): {type(e).__name__}: {e}"), file=sys.stderr)

    from .secim import secim
    _say(L("5/6 Personal files: gathering photos, videos, music and documents in SELECTED",
           "5/6 Kişisel dosyalar: fotoğraf, video, ses ve belgeler SELECTED klasöründe toplanıyor"))
    try:
        secim(out, log=lambda m: print(m, file=sys.stderr))
    except Exception as e:  # noqa: BLE001 - an extra step must not cost the report
        print(L(f"WARNING (personal files): {type(e).__name__}: {e}",
                f"UYARI (kişisel dosyalar): {type(e).__name__}: {e}"), file=sys.stderr)

    progress.stage(6)
    _say(L("6/6 Report", "6/6 Rapor"))
    from .report import report
    path = report(case, out)
    progress.finish(ok=True, detail=path)
    hours = (time.time() - t0) / 3600
    _say(L(f"DONE ({hours:.1f} hours). Report: {path}", f"BİTTİ ({hours:.1f} saat). Rapor: {path}"))
    return 0


def _regeom_step(case: str, out: str, include_deleted: bool) -> None:
    """Carved files can reveal where an old volume, whose start analyze could only guess, really began. Then
    analyse again and rewrite the old volumes' files (crash-safe through the .regeom_pending marker)."""
    pending = os.path.join(out, ".regeom_pending")
    from .regeom import regeom
    if regeom(case, out, log=lambda m: print(m, file=sys.stderr)):
        with open(pending, "w") as f:
            f.write(time.strftime("%Y-%m-%dT%H:%M:%S"))
    if os.path.exists(pending):
        _say(L("Old volumes located with the help of carved files: analysing again and rewriting old files",
               "Kazınan dosyalar sayesinde eski birimlerin yeri bulundu: yeniden analiz, eski dosyalar yeniden yazılıyor"))
        from .analyze import analyze
        analyze(case)
        _reextract_old(case, out, include_deleted)
        os.remove(pending)


def _reextract_old(case: str, out: str, include_deleted: bool) -> None:
    """Remove the old-volume outputs (VOLn_old*) and write them again with the current analysis."""
    import csv
    import re
    import shutil
    from .extract import extract
    old = re.compile(r"^VOL\d+_old")
    for name in os.listdir(out):
        if old.match(name):
            p = os.path.join(out, name)
            if os.path.isdir(p):
                shutil.rmtree(p)
            else:
                os.remove(p)
    spath = os.path.join(out, "summary.json")
    if os.path.exists(spath):
        with open(spath, encoding="utf-8") as f:
            summ = {k: v for k, v in json.load(f).items() if not old.match(k)}
        with open(spath, "w", encoding="utf-8") as f:
            json.dump(summ, f, indent=1)
    vpath = os.path.join(out, "validation.csv")
    if os.path.exists(vpath):
        from . import validate as V
        csv.field_size_limit(1 << 30)
        V._repair_tail(vpath)
        with open(vpath, encoding="utf-8", newline="") as f:
            rows = [r for r in csv.DictReader(f) if not (r.get("source") == "named" and old.match(r.get("path") or ""))]
        with open(vpath + ".tmp", "w", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, V.VFIELDS, extrasaction="ignore")
            w.writeheader()
            w.writerows(rows)
        os.replace(vpath + ".tmp", vpath)
    extract(case, out, include_deleted=include_deleted, include_current=False, merge_summary=True)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="ntfsrecon",
                                 description=f"ntfsrecon {__version__}: recovers the old NTFS tree from a disk image "
                                             "(never writes to the image). Set FORMATBACK_LANG=tr for Turkish output.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="all in one: scan → analyze → extract → carve → validate → report (resumable)")
    r.add_argument("image")
    r.add_argument("work", help="work folder (recon/ and RECOVERED/ go here)")
    r.add_argument("--no-carve", action="store_true", help="skip the PhotoRec carving stage")
    r.add_argument("--include-deleted", action="store_true", help="also write files that were already deleted before the format, under $DELETED")
    r.add_argument("--include-current", action="store_true",
                   help="also write the files of the current (visible now) volumes, under VOLn_current")
    r.add_argument("--photorec", default="photorec")

    s = sub.add_parser("scan", help="scan the whole image (FILE/INDX/boot) -> CASE/case.sqlite")
    s.add_argument("image")
    s.add_argument("case")
    s.add_argument("--chunk-mib", type=int, default=32)
    s.add_argument("--start", type=int, help="byte offset (default: where it stopped)")
    s.add_argument("--end", type=int)

    a = sub.add_parser("analyze", help="find volumes, geometry and the space used by the new file system")
    a.add_argument("case")

    t = sub.add_parser("tree", help="summary and file list (writes no files)")
    t.add_argument("case")
    t.add_argument("--volume", type=int, action="append")
    t.add_argument("--out", help="folder for the list/manifest (default CASE/list)")
    t.add_argument("--include-deleted", action="store_true")

    e = sub.add_parser("extract", help="write the files")
    e.add_argument("case")
    e.add_argument("out")
    e.add_argument("--volume", type=int, action="append", help="volume number (may be repeated); default: all old volumes")
    e.add_argument("--include-deleted", action="store_true", help="also write files that were already deleted before the format, under $DELETED")
    e.add_argument("--include-current", action="store_true", help="also write the current (new) volume")
    e.add_argument("--only", help="only files under this folder (whole path components, e.g. 'Users/Ali/Pictures')")
    e.add_argument("--resume", action="store_true", help="continue an interrupted extraction (skip rows already in the manifest)")

    c = sub.add_parser("carve", help="carve with PhotoRec; drops copies of files already recovered by name")
    c.add_argument("case")
    c.add_argument("out")
    c.add_argument("--photorec", default="photorec")

    v = sub.add_parser("validate", help="check the integrity of recovered files -> OUT/validation.csv")
    v.add_argument("out")
    v.add_argument("--workers", type=int)

    co = sub.add_parser("collect", help="gather all recovered files of some types (default jpg) in OUT/JPG (hard links)")
    co.add_argument("out")
    co.add_argument("--ext", default="jpg,jpeg")

    th = sub.add_parser("thumbs", help="pull the small pictures out of Windows thumbnail caches (file or folder)")
    th.add_argument("src")
    th.add_argument("dest")

    vf = sub.add_parser("videofix", help="give moov-less videos back their index found elsewhere -> OUT/VIDEO_REPAIR")
    vf.add_argument("case")
    vf.add_argument("out")
    vf.add_argument("--rescan", action="store_true", help="read the image again even if a census exists")

    se = sub.add_parser("secim", help="personal photos/videos/audio/documents, checked and deduplicated -> OUT/SELECTED")
    se.add_argument("out")

    rs = sub.add_parser("restatus", help="apply the current trust rules to an existing OUT (no file rewritten)")
    rs.add_argument("out")

    p = sub.add_parser("report", help="OUT/REPORT.html")
    p.add_argument("case")
    p.add_argument("out")

    args = ap.parse_args(argv)
    if args.cmd == "run":
        return run_all(args.image, args.work, not args.no_carve, args.include_deleted, args.photorec,
                       args.include_current)
    if args.cmd == "scan":
        from .scan import scan
        print(json.dumps(scan(args.image, args.case, args.chunk_mib, args.start, args.end), indent=1))
    elif args.cmd == "analyze":
        from .analyze import analyze
        res = analyze(args.case)
        print(json.dumps({k: res[k] for k in ("volumes", "duplicate_records", "unassigned_records")}, indent=1,
                         default=str)[:20000])
    elif args.cmd == "tree":
        from .extract import extract
        out = args.out or os.path.join(args.case, "list")
        print(json.dumps(extract(args.case, out, args.volume, args.include_deleted, dry_run=True), indent=1))
        print(L(f"List: {out}/*.manifest.csv", f"Liste: {out}/*.manifest.csv"), file=sys.stderr)
    elif args.cmd == "extract":
        from .extract import extract
        print(json.dumps(extract(args.case, args.out, args.volume, args.include_deleted, args.only,
                                 include_current=args.include_current, resume=args.resume), indent=1))
    elif args.cmd == "carve":
        from .carve import CarveError, carve
        try:
            print(json.dumps(carve(args.case, args.out, photorec=args.photorec), indent=1, default=str))
        except CarveError as e:
            print(L(f"ERROR: {e}", f"HATA: {e}"), file=sys.stderr)
            return 2
    elif args.cmd == "validate":
        from .validate import validate
        print(json.dumps(validate(args.out, workers=args.workers), indent=1, default=str))
    elif args.cmd == "collect":
        from .collect import collect
        print(json.dumps(collect(args.out, exts=args.ext.split(",")), indent=1))
    elif args.cmd == "thumbs":
        from .thumbs import extract as thumbs_extract
        print(json.dumps(thumbs_extract(args.src, args.dest), indent=1))
    elif args.cmd == "videofix":
        from .videofix import videofix
        print(json.dumps(videofix(args.case, args.out, log=lambda m: print(m, file=sys.stderr),
                                  rescan=args.rescan), indent=1))
    elif args.cmd == "secim":
        from .secim import secim
        print(json.dumps(secim(args.out, log=lambda m: print(m, file=sys.stderr)), indent=1))
    elif args.cmd == "restatus":
        from .restatus import restatus
        print(json.dumps(restatus(args.out), indent=1))
    elif args.cmd == "report":
        from .report import report
        print(report(args.case, args.out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
