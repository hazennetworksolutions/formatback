"""FormatBack for Windows.

    FormatBack.bat / FormatBack.pyw      the app window (asks for administrator rights once)
    python -m winsaver menu            the same steps in a plain console (run as administrator)
    python -m winsaver app --demo      the app with a fake backend (development; touches no disk)
"""
from __future__ import annotations

import argparse
import os
import re
import sys
import time

from . import core
from . import windisk as W
from .i18n import _, set_lang
from .ui import Stop, ui

MENU = [
    ("1", lambda: _("Show disks", "Diskleri göster"), core.cmd_status),
    ("2", lambda: _("Turn protection ON", "Korumayı AÇ"), core.cmd_protect),
    ("3", lambda: _("Prepare the target (once)", "Hedefi hazırla (bir kez)"), core.cmd_target),
    ("4", lambda: _("Find the disk to recover", "Kurtarılacak diski bul"), core.cmd_source),
    ("5", lambda: _("Take the image (hours, resumable)", "İmaj al (saatler sürer, devam eder)"), core.cmd_image_interactive),
    ("6", lambda: _("Recover (hours, resumable)", "Kurtar (saatler sürer, devam eder)"), core.cmd_recover_interactive),
    ("7", lambda: _("Self-test with a virtual disk", "Sanal diskle kendi kendini test et"), core.cmd_selftest),
    ("8", lambda: _("Turn protection OFF (when all is done)", "Korumayı KAPAT (iş bitince)"), core.cmd_unprotect),
    ("9", lambda: _("Split the target back into separate disks", "Hedefi ayrı disklere geri böl"),
     core.cmd_target_restore),
]


def menu() -> int:
    os.system("")      # ANSI colours in the Windows console
    if not W.is_admin():
        ui().error(_("Not running as administrator. Start FormatBack.bat.", "Yönetici olarak çalışmıyor. FormatBack.bat ile başlat."))
        input("Enter...")
        return 1
    while True:
        print("\n==== FormatBack ====")
        for key, label, _fn in MENU:
            print(f"  {key}) {label()}")
        print(f"  L) {_('Türkçe', 'English')}")
        print(f"  0) {_('Exit', 'Çıkış')}")
        c = input("> ").strip().upper()
        if c == "0":
            return 0
        if c == "L":
            set_lang("tr" if _("en", "tr") == "en" else "en")
            continue
        fn = next((f for k, _l, f in MENU if k == c), None)
        if not fn:
            continue
        try:
            fn()
        except Stop as e:
            ui().warn(str(e))
        except KeyboardInterrupt:
            ui().say(_("Stopped. The same step resumes where it left off.", "Durduruldu. Aynı adım kaldığı yerden devam eder."))
        except Exception as e:  # noqa: BLE001
            ui().error(f"{type(e).__name__}: {e}")


_ANSI = re.compile(r"\x1b\[[0-9;]*m")


class _Tee:
    """Console output also goes to windows/state/log_*.txt (for remote help)."""

    def __init__(self, stream, f):
        self.stream, self.f = stream, f

    def write(self, x):
        self.stream.write(x)
        try:
            self.f.write(_ANSI.sub("", x))
            self.f.flush()
        except (OSError, ValueError):
            pass
        return len(x)

    def flush(self):
        self.stream.flush()

    def __getattr__(self, k):
        return getattr(self.stream, k)


def _start_console_log():
    try:
        os.makedirs(core.STATE_DIR, exist_ok=True)
        f = open(os.path.join(core.STATE_DIR, f"log_{time.strftime('%Y%m%d_%H%M%S')}.txt"), "a", encoding="utf-8")
        sys.stdout = _Tee(sys.stdout, f)
        sys.stderr = _Tee(sys.stderr, f)
    except OSError:
        pass


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="winsaver")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("menu")
    a = sub.add_parser("app", help="start the app server (administrator)")
    a.add_argument("--demo", action="store_true", help="fake disks; touches nothing (development)")
    a.add_argument("--port", type=int, default=0)
    a.add_argument("--token")
    a.add_argument("--no-browser", action="store_true")
    sub.add_parser("launch", help="open the app window (asks for administrator rights if needed)")
    s = sub.add_parser("selftest")
    s.add_argument("--no-carve", action="store_true")
    args = ap.parse_args(argv)
    if args.cmd == "app":
        from . import app
        return app.serve(demo=args.demo, port=args.port, token=args.token, browser=not args.no_browser)
    if args.cmd == "launch":
        from . import app
        return app.launch()
    _start_console_log()
    try:
        if args.cmd == "selftest":
            return core.cmd_selftest(no_carve=args.no_carve) or 0
        return menu()
    except Stop as e:
        ui().warn(str(e))
        return 2


if __name__ == "__main__":
    sys.exit(main())
