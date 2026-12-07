"""How commands talk to the person: plain console, or the app window (winsaver.app sets its own UI)."""
from __future__ import annotations

import sys
import threading

from .i18n import _


class Stop(Exception):
    """The step ends here (refused, cancelled or unsafe). The message is for the person."""


stop_event = threading.Event()      # set by the Stop button; long steps check it


class ConsoleUI:
    RED, YLW, GRN, BLD, RST = "\033[31m", "\033[33m", "\033[32m", "\033[1m", "\033[0m"

    def say(self, msg: str = "") -> None:
        print(msg, flush=True)

    def warn(self, msg: str) -> None:
        print(f"{self.YLW}{self.BLD}{_('WARNING', 'UYARI')}:{self.RST} {msg}", flush=True)

    def ok(self, msg: str) -> None:
        print(f"{self.GRN}OK:{self.RST} {msg}", flush=True)

    def error(self, msg: str) -> None:
        print(f"{self.RED}{self.BLD}{_('ERROR', 'HATA')}:{self.RST} {msg}", flush=True)

    def progress(self, fraction: float | None, text: str) -> None:
        sys.stdout.write("\r  " + text + "   ")
        sys.stdout.flush()

    def progress_done(self) -> None:
        sys.stdout.write("\n")

    def phase(self, i: int, n: int, label: str) -> None:
        print(f"\n{self.BLD}[{i}/{n}] {label}{self.RST}", flush=True)

    def confirm(self, word: str, title: str, text: str = "", danger: bool = False, rows=None,
                action: str | None = None) -> None:
        print(f"\n{self.BLD}{title}{self.RST}")
        for k, v in rows or []:
            print(f"  {k:<14} {v}")
        if text:
            print(text)
        ans = input(_("Type {w} to continue (Enter cancels): ", "Devam etmek için {w} yaz (vazgeçmek için Enter): ")
                    .format(w=f"{self.BLD}{word}{self.RST}")).strip()
        if ans != word:
            raise Stop(_("Cancelled.", "Vazgeçildi."))

    def choose(self, title: str, text: str, options: list[tuple[str, str]], multi: bool = False,
               none_label: str | None = None, default: str | None = None) -> list[str]:
        print(f"\n{self.BLD}{title}{self.RST}")
        if text:
            print(text)
        for i, (_v, label) in enumerate(options, 1):
            print(f"  {i}) {label}")
        if none_label:
            print(f"  0) {none_label}")
        raw = input(_("Choice{s}: ", "Seçim{s}: ").format(s=_(" (several: 1 3)", " (birden çok: 1 3)") if multi else "")).split()
        if not raw and default is not None and any(v == default for v, _l in options):
            return [default]
        if none_label and raw in ([], ["0"]):
            return []
        try:
            idx = sorted({int(x) for x in raw})
        except ValueError:
            raise Stop(_("Invalid choice.", "Geçersiz seçim.")) from None
        if not idx or any(i < 1 or i > len(options) for i in idx) or (not multi and len(idx) != 1):
            raise Stop(_("Invalid choice.", "Geçersiz seçim."))
        return [options[i - 1][0] for i in idx]

    def text(self, title: str, prompt: str, default: str = "") -> str:
        print(f"\n{self.BLD}{title}{self.RST}")
        return input(f"{prompt} [{default}]: ").strip() or default


_ui = ConsoleUI()


def ui():
    return _ui


def set_ui(u) -> None:
    global _ui
    _ui = u
