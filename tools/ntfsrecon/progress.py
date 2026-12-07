"""Machine-readable progress for the UI: WORK/progress.json, written atomically and rate-limited.

Contract (read by tools/ui):
{
  "state":   "running" | "done" | "error",
  "stage":   1..6, "stages": 6,
  "stage_name": "Scan",            # human readable, English or Turkish (FORMATBACK_LANG=tr)
  "pct":     0..100 | null,        # progress within the stage (null = unknown)
  "detail":  "free text",          # e.g. "12.3 GB / 931 GB, 145 MB/s"
  "eta_s":   seconds | null,       # stage ETA if known
  "started": epoch, "stage_started": epoch, "updated": epoch,
  "error":   "message" (only when state == error),
  "history": [{"stage": n, "stage_name": s, "seconds": t}, ...]   # finished stages
}
Everything is a no-op unless configure() was called, so library use and tests are unaffected.
"""
from __future__ import annotations

import json
import os
import time

from .i18n import L

# stage number -> (English, Turkish)
STAGES = {1: ("Scan", "Tarama"), 2: ("Analysis", "Analiz"), 3: ("Extracting files", "Dosyaları çıkarma"),
          4: ("Carving (PhotoRec)", "Kazıma (PhotoRec)"), 5: ("Checking", "Doğrulama"), 6: ("Report", "Rapor")}


def stage_name(n: int) -> str:
    """Human-readable name of stage n in the current language."""
    return L(*STAGES[n]) if n in STAGES else str(n)

_path: str | None = None
_state: dict = {}
_last_write = 0.0


def configure(path: str | None) -> None:
    global _path, _state
    _path = path
    _state = {}
    if path and os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as f:
                _state = json.load(f)
        except (OSError, ValueError):
            _state = {}
    now = time.time()
    _state.setdefault("started", now)
    _state.setdefault("history", [])
    _state["state"] = "running"
    _state.pop("error", None)
    _state["stages"] = len(STAGES)


def _write(force: bool = False) -> None:
    global _last_write
    if not _path:
        return
    now = time.time()
    if not force and now - _last_write < 1.0:
        return
    _last_write = now
    _state["updated"] = now
    tmp = _path + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(_state, f, ensure_ascii=False)
        os.replace(tmp, _path)
    except OSError:
        pass


def stage(n: int, detail: str = "") -> None:
    if not _path:
        return
    now = time.time()
    if _state.get("stage") and _state.get("stage") != n and _state.get("stage_started"):
        _state["history"] = [h for h in _state["history"] if h["stage"] != _state["stage"]] + [
            dict(stage=_state["stage"], stage_name=_state.get("stage_name", ""),
                 seconds=round(now - _state["stage_started"]))]
    _state.update(stage=n, stage_name=stage_name(n), pct=0.0, detail=detail, eta_s=None,
                  stage_started=now, state="running")
    _write(force=True)


def update(pct: float | None = None, detail: str | None = None, eta_s: float | None = None,
           done: int | None = None, total: int | None = None) -> None:
    """Either pct directly, or done/total (ETA is derived from the stage start)."""
    if not _path:
        return
    if done is not None and total:
        pct = 100.0 * done / total
        el = time.time() - _state.get("stage_started", time.time())
        if done > 0 and el > 3:
            eta_s = el * (total - done) / done
    if pct is not None:
        _state["pct"] = round(max(0.0, min(100.0, pct)), 2)
    if detail is not None:
        _state["detail"] = detail
    _state["eta_s"] = None if eta_s is None else round(eta_s)
    _write()


def finish(ok: bool = True, error: str = "", detail: str = "") -> None:
    if not _path:
        return
    now = time.time()
    if _state.get("stage") and _state.get("stage_started"):
        _state["history"] = [h for h in _state["history"] if h["stage"] != _state["stage"]] + [
            dict(stage=_state["stage"], stage_name=_state.get("stage_name", ""),
                 seconds=round(now - _state["stage_started"]))]
    _state["state"] = "done" if ok else "error"
    if ok:
        _state["pct"] = 100.0
    if error:
        _state["error"] = error
    if detail:
        _state["detail"] = detail
    _write(force=True)
