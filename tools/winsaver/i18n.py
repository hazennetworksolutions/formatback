"""English by default, Turkish on request. The choice is also exported as FORMATBACK_LANG so the recovery
engine (ntfsrecon, run as a child process) speaks the same language."""
from __future__ import annotations

import os

_lang = "tr" if os.environ.get("FORMATBACK_LANG", "en").lower().startswith("tr") else "en"


def lang() -> str:
    return _lang


def set_lang(value: str) -> str:
    global _lang
    _lang = "tr" if str(value).lower().startswith("tr") else "en"
    os.environ["FORMATBACK_LANG"] = _lang
    return _lang


def _(en: str, tr: str) -> str:
    return tr if _lang == "tr" else en


set_lang(_lang)
