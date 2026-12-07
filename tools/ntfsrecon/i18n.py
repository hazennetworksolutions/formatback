"""Tiny i18n helper for user-facing text: English by default, Turkish with FORMATBACK_LANG=tr.

    from .i18n import L
    log(L("Scan finished", "Tarama bitti"))

The language is read at call time, so tests (and long-running callers) can switch it with the
environment variable or set_lang(). Machine-readable values (status codes, note codes, JSON keys,
CSV column names, file and folder names) are never translated.
"""
from __future__ import annotations

import os

SUPPORTED = ("en", "tr")
DEFAULT = "en"
ENV = "FORMATBACK_LANG"


def _norm(lang: str | None) -> str:
    lang = (lang or "").strip().lower().replace("-", "_").split("_")[0]
    return lang if lang in SUPPORTED else DEFAULT


def get_lang() -> str:
    """Current language: "en" or "tr"."""
    return _norm(os.environ.get(ENV))


def set_lang(lang: str | None) -> str:
    """Switch the language for this process (and its children). Unknown values fall back to English."""
    lang = _norm(lang)
    os.environ[ENV] = lang
    return lang


def is_tr() -> bool:
    return get_lang() == "tr"


def L(en: str, tr: str) -> str:
    """Return the text for the current language."""
    return tr if get_lang() == "tr" else en


def __getattr__(name: str):
    # `i18n.LANG` always reflects the current setting.
    if name == "LANG":
        return get_lang()
    raise AttributeError(name)
