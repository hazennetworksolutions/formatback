"""The FormatBack app window: a small local web app (127.0.0.1 + secret token) shown in an Edge app window.

    launch()  runs as the normal user: starts the server with administrator rights (one UAC prompt) if it is
              not already running, then opens the window (non-elevated browser).
    serve()   runs elevated: HTTP API + one task at a time in a worker thread.
"""
from __future__ import annotations

import ctypes
import hmac
import http.server
import json
import mimetypes
import os
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import traceback
import urllib.parse

from . import core
from . import windisk as W
from .i18n import _, lang, set_lang
from .ui import Stop, set_ui, stop_event

WEB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")


def code_stamp() -> str:
    """Changes whenever the program files change: an older server still running is replaced on next launch."""
    import hashlib
    h = hashlib.sha256()
    here = os.path.dirname(os.path.abspath(__file__))
    for d in (here, WEB):
        for fn in sorted(os.listdir(d)):
            p = os.path.join(d, fn)
            if os.path.isfile(p) and fn.endswith((".py", ".js", ".css", ".html")):
                st = os.stat(p)
                h.update(f"{fn}:{st.st_size}:{int(st.st_mtime)};".encode())
    return h.hexdigest()[:16]


CODE = code_stamp()
APP_JSON = "app.json"
from . import VERSION, RELEASED  # noqa: E402


# ============================================================================================ log + questions
class Hub:
    """Shared state between the worker thread and the HTTP handlers."""

    def __init__(self, logfile: str | None):
        self.lock = threading.RLock()
        self.lines: list[dict] = []      # {i, t, kind, text}
        self.seq = 0
        self.question: dict | None = None
        self.answer = None
        self.answered = threading.Event()
        self.task: dict | None = None
        self.progress: dict | None = None
        self.logf = open(logfile, "a", encoding="utf-8") if logfile else None
        self.disks: list[dict] = []
        self.disks_at = 0.0
        self.disks_err = ""
        self.last_seen = time.time()
        self.window_seen: float | None = None     # last request from an open app window (not from scripts)
        self.bye_at = 0.0                         # a window said it is closing

    def busy(self) -> bool:
        return bool((self.task and self.task.get("running")) or self.question)

    def log(self, kind: str, text: str) -> None:
        with self.lock:
            for part in str(text).split("\n"):
                self.seq += 1
                self.lines.append(dict(i=self.seq, t=time.strftime("%H:%M:%S"), kind=kind, text=part))
            if len(self.lines) > 5000:
                del self.lines[:1000]
        if self.logf:
            try:
                self.logf.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} [{kind}] {text}\n")
                self.logf.flush()
            except (OSError, ValueError):
                pass

    def ask(self, q: dict):
        with self.lock:
            q["id"] = secrets.token_hex(4)
            self.answer = None
            self.answered.clear()
            self.question = q
        while not self.answered.wait(0.5):
            if stop_event.is_set():
                with self.lock:
                    self.question = None
                raise Stop(_("Cancelled.", "Vazgeçildi."))
        with self.lock:
            self.question = None
            return self.answer


class WebUI:
    """core.* talks to this; questions become dialogs in the window."""

    def __init__(self, hub: Hub):
        self.h = hub

    def say(self, msg: str = "") -> None:
        self.h.log("info", msg)

    def warn(self, msg: str) -> None:
        self.h.log("warn", msg)

    def ok(self, msg: str) -> None:
        self.h.log("ok", msg)

    def error(self, msg: str) -> None:
        self.h.log("error", msg)

    def progress(self, fraction, text: str) -> None:
        with self.h.lock:
            self.h.progress = dict(fraction=fraction, text=text, t=time.time())

    def phase(self, i: int, n: int, label: str) -> None:
        with self.h.lock:
            if self.h.task:
                self.h.task["phase"] = dict(i=i, n=n, label=label)
        self.h.log("step", f"[{i}/{n}] {label}")

    def progress_done(self) -> None:
        with self.h.lock:
            last = (self.h.progress or {}).get("text")
            self.h.progress = None
        if last:
            self.h.log("info", last)

    def confirm(self, word: str, title: str, text: str = "", danger: bool = False, rows=None,
                action: str | None = None) -> None:
        """A typed word. rows: (label, value) pairs shown as a review table; action: the button's label."""
        self.h.log("info", f"? {title}")
        ans = self.h.ask(dict(kind="confirm", word=word, title=title, text=text, danger=danger,
                              rows=[[str(k), str(v)] for k, v in rows or []], action=action))
        if ans != word:
            raise Stop(_("Cancelled.", "Vazgeçildi."))
        self.h.log("info", f"✓ {word}")

    def choose(self, title: str, text: str, options, multi: bool = False, none_label: str | None = None,
               default: str | None = None):
        ans = self.h.ask(dict(kind="choose", title=title, text=text, multi=multi, none_label=none_label,
                              options=[dict(value=v, label=l) for v, l in options], default=default))
        if ans is None:
            raise Stop(_("Cancelled.", "Vazgeçildi."))
        vals = [str(x) for x in (ans if isinstance(ans, list) else [ans])]
        allowed = {v for v, _l in options}
        if any(v not in allowed for v in vals) or (not multi and len(vals) > 1) or (not vals and not none_label):
            raise Stop(_("Invalid choice.", "Geçersiz seçim."))
        return vals

    def text(self, title: str, prompt: str, default: str = "") -> str:
        ans = self.h.ask(dict(kind="text", title=title, text=prompt, default=default))
        if ans is None:
            raise Stop(_("Cancelled.", "Vazgeçildi."))
        return str(ans).strip() or default


# ============================================================================================ tasks
ACTIONS = {
    "protect": (lambda a: core.cmd_protect(), lambda a: _("Protection", "Koruma")),
    "target": (lambda a: core.cmd_target(), lambda a: _("Target", "Hedef")),
    "newdisk": (lambda a: core.cmd_newdisk(), lambda a: _("Recover a new disk", "Yeni disk kurtar")),
    "continue": (lambda a: core.cmd_case_continue(a), lambda a: _("Continue {n}", "{n} devam").format(n=a)),
    "source": (lambda a: core.cmd_source(), lambda a: _("Find disk", "Diski bul")),
    "image": (lambda a: core.cmd_image_interactive(), lambda a: _("Image", "İmaj")),
    "recover": (lambda a: core.cmd_recover_interactive(), lambda a: _("Recovery", "Kurtarma")),
    "selftest": (lambda a: core.cmd_selftest(), lambda a: _("Self-test", "Kendi kendini test")),
    "unprotect": (lambda a: core.cmd_unprotect(), lambda a: _("Protection off", "Korumayı kapat")),
    "restore": (lambda a: core.cmd_target_restore(), lambda a: _("Split target", "Hedefi böl")),
    "erase": (lambda a: core.cmd_erase(), lambda a: _("Secure erase", "Güvenli silme")),
    "erasetest": (lambda a: core.cmd_erase_selftest(), lambda a: _("Erase test", "Silme testi")),
    "release": (lambda a: core.cmd_release(), lambda a: _("Give a disk back", "Diski geri ver")),
    "erasereport": (lambda a: core.cmd_erase_report(a), lambda a: _("Erase report", "Silme raporu")),
    "quicklook": (lambda a: core.cmd_quick_look(), lambda a: _("Quick look", "Hızlı bakış")),
}
NEEDS_ARG = {"continue", "erasereport"}


def start_task(hub: Hub, action: str, arg: str | None = None) -> str | None:
    if action not in ACTIONS:
        return "unknown action"
    arg = (str(arg) if arg else None) if action in NEEDS_ARG else None
    if action in NEEDS_ARG and not arg:
        return "missing argument"
    with hub.lock:
        if hub.task and hub.task.get("running"):
            return _("Another step is running.", "Başka bir adım çalışıyor.")
        stop_event.clear()
        hub.progress = None
        task = dict(action=action, arg=arg, title=ACTIONS[action][1](arg), running=True, started=time.time(),
                    result=None, message="", phase=None)
        hub.task = task

    def run():
        hub.log("step", f"▶ {task['title']}")
        try:
            ACTIONS[action][0](arg)
            task["result"] = "ok"
        except Stop as e:
            task["result"] = "stopped"
            task["message"] = str(e)
            hub.log("warn", str(e))
        except Exception as e:  # noqa: BLE001
            task["result"] = "error"
            task["message"] = f"{type(e).__name__}: {e}"
            hub.log("error", task["message"])
            hub.log("debug", traceback.format_exc())
        finally:
            task["running"] = False
            task["ended"] = time.time()
            with hub.lock:
                hub.progress = None
            refresh_disks(hub, force=True)
    threading.Thread(target=run, daemon=True, name=f"task-{action}").start()
    return None


def refresh_disks(hub: Hub, force: bool = False) -> None:
    if not force and time.time() - hub.disks_at < 8:
        return
    try:
        disks = W.list_disks()
        hub.disks_err = ""
    except Exception as e:  # noqa: BLE001
        hub.disks_err = str(e)[:300]
        return
    hub.disks = disks
    hub.disks_at = time.time()


def disk_watch(hub: Hub) -> None:
    """While protection is on, any unknown disk that shows up online is switched off for Windows at once,
    even when no step is running."""
    tried: set[str] = set()
    while True:
        time.sleep(3)
        try:
            busy = hub.task and hub.task.get("running")
            # while a step runs, ask Windows about the disks rarely: every query also reaches the source disk
            if not busy or time.time() - hub.disks_at > 60:
                refresh_disks(hub, force=True)
            st = core.load_state()
            if st.get("protect") and not busy:
                for d in core.guard_new_disks(st, hub.disks):
                    hub.log("warn", _("A new disk appeared (#{n} {m}) and was switched off for Windows at once.",
                                      "Yeni bir disk takıldı (#{n} {m}) ve Windows için hemen kapatıldı.")
                            .format(n=d["number"], m=d["name"]))
                    refresh_disks(hub, force=True)
            if not busy:
                for d in core.bring_back_released(st, hub.disks, tried):
                    hub.log("info", _("Disk #{n} ({m}) was given back to Windows earlier: switched on again.",
                                      "Disk #{n} ({m}) daha önce Windows'a geri verilmişti: yeniden açıldı.")
                            .format(n=d["number"], m=d["name"]))
                    refresh_disks(hub, force=True)
        except Exception as e:  # noqa: BLE001
            hub.disks_err = str(e)[:300]


def snapshot(hub: Hub) -> dict:
    st = core.load_state()
    disks = []
    for d in sorted(hub.disks, key=lambda x: x["number"]):
        disks.append(dict(number=d["number"], name=d["name"], serial=core.serial(d), bus=d["bus"], size=d["size"],
                          offline=d["offline"], readonly=d["readonly"], letters=d["letters"],
                          vols=[dict(letter=(v.get("letter") or "") if not d["offline"] else "", label=v.get("label") or "")
                                for v in d["volumes"] if v.get("letter") or v.get("label")],
                          roles=core.roles(d, st)))
    cases = core.list_cases(st)
    tp = st.get("target_path")
    target = None
    if tp and os.path.isdir(tp):
        try:
            target = dict(path=tp, free=W.free_bytes(tp), used=W.volume_used(tp))
        except OSError:
            target = dict(path=tp, free=None, used=None)
        target["members"] = core.target_members(st, hub.disks)
        target["split"] = bool(st.get("pool_orig"))
    present_sources = [d for d in hub.disks if d["key"] in st.get("sources", [])]
    steps = dict(
        protect=bool(st.get("protect")),
        target=bool(target),
        source=bool(present_sources) or any(c["image_done"] for c in cases),
        image=any(c["image_done"] for c in cases),
        recover=any(c["report"] for c in cases),
    )
    with hub.lock:
        task = dict(hub.task) if hub.task else None
        if task and task.get("action") in ACTIONS:
            task["title"] = ACTIONS[task["action"]][1](task.get("arg"))      # in the current language
        q = dict(hub.question) if hub.question else None
        prog = dict(hub.progress) if hub.progress else None
    return dict(version=VERSION, released=RELEASED, code=CODE, lang=lang(), admin=W.is_admin(), demo=getattr(W, "DEMO", False),
                protect=bool(st.get("protect")), target=target, disks=disks, disks_error=hub.disks_err,
                cases=cases, steps=steps, task=task, question=q, progress=prog, log_seq=hub.seq,
                erases=core.list_erases(st),
                photorec=bool(core.find_photorec()))


# ============================================================================================ HTTP
class Handler(http.server.BaseHTTPRequestHandler):
    hub: Hub = None
    token: str = ""
    port: int = 0
    server_version = "FormatBack"

    def log_message(self, *a):
        pass

    def _host_ok(self) -> bool:
        h = (self.headers.get("Host") or "").lower()
        return h in (f"127.0.0.1:{self.port}", f"localhost:{self.port}")

    def _authed(self, q) -> bool:
        tok = (q.get("t") or [""])[0] or self.headers.get("X-Token", "")
        if not tok:
            for part in (self.headers.get("Cookie") or "").split(";"):
                k, _s, v = part.strip().partition("=")
                if k == "ds_token":
                    tok = v
        return bool(tok) and hmac.compare_digest(tok, self.token)

    def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def do_GET(self):  # noqa: N802
        u = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(u.query)
        if not self._host_ok():
            return self._send(403, b"forbidden", "text/plain")
        if u.path.startswith("/static/"):
            name = os.path.basename(u.path)
            p = os.path.join(WEB, name)
            if not os.path.isfile(p):
                return self._send(404, b"not found", "text/plain")
            with open(p, "rb") as f:
                return self._send(200, f.read(), mimetypes.guess_type(p)[0] or "application/octet-stream",
                                  {"Cache-Control": "no-cache"})
        if not self._authed(q):
            return self._send(403, "Open FormatBack from its launcher.".encode(), "text/plain; charset=utf-8")
        self.hub.last_seen = time.time()
        if u.path in ("/", "/index.html") or self.headers.get("X-DS-Window"):
            self.hub.window_seen = time.time()
        if u.path in ("/", "/index.html"):
            with open(os.path.join(WEB, "index.html"), "rb") as f:
                body = f.read().replace(b"<!--TOKEN-->", f'<meta name="ds-token" content="{self.token}">'.encode())
            return self._send(200, body, "text/html; charset=utf-8",
                              {"Set-Cookie": f"ds_token={self.token}; Path=/; HttpOnly; SameSite=Strict",
                               "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; "
                                                          "style-src 'self'; script-src 'self'; frame-ancestors 'none'"})
        if u.path == "/api/state":
            return self._json(snapshot(self.hub))
        if u.path == "/api/results":
            res = core.case_results((q.get("case") or [""])[0])
            return self._json(res) if res else self._json(dict(error="not found"), 404)
        if u.path == "/api/log":
            since = int((q.get("since") or ["0"])[0] or 0)
            with self.hub.lock:
                lines = [x for x in self.hub.lines if x["i"] > since][-1500:]
            return self._json(dict(lines=lines))
        if u.path.startswith("/report/"):
            return self._report(u.path)
        if u.path.startswith("/erase/"):
            p = core.erase_report_file(core.load_state(), urllib.parse.unquote(u.path[7:]))
            if not p:
                return self._send(404, b"not found", "text/plain")
            with open(p, "rb") as f:
                return self._send(200, f.read(), "text/html; charset=utf-8",
                                  {"Content-Security-Policy": "default-src 'self' 'unsafe-inline' data:"})
        return self._send(404, b"not found", "text/plain")

    def _report(self, path: str):
        """Serve a case's RECOVERED folder read-only (so the report opens in the normal, non-admin browser)."""
        parts = [urllib.parse.unquote(p) for p in path.split("/")[2:]]
        if not parts or not parts[0]:
            return self._send(404, b"not found", "text/plain")
        case = next((c for c in core.list_cases() if c["name"] == parts[0]), None)
        if not case:
            return self._send(404, b"not found", "text/plain")
        folder, report = core.results_dir(case["path"])
        base = os.path.realpath(folder)
        rel = "/".join(parts[1:]) or report
        p = os.path.realpath(os.path.join(base, *rel.split("/")))
        if os.path.normcase(os.path.commonpath([p, base])) != os.path.normcase(base) or not os.path.isfile(p):
            return self._send(404, b"not found", "text/plain")
        if os.path.getsize(p) > 64 << 20:
            return self._send(413, b"too large to show here; open the folder", "text/plain")
        with open(p, "rb") as f:
            body = f.read()
        ctype = mimetypes.guess_type(p)[0] or "application/octet-stream"
        if ctype.startswith("text/"):
            ctype += "; charset=utf-8"
        return self._send(200, body, ctype, {"Content-Security-Policy": "default-src 'self' 'unsafe-inline' data:"})

    def do_POST(self):  # noqa: N802
        u = urllib.parse.urlsplit(self.path)
        if not self._host_ok() or not self._authed({}) or self.headers.get("X-Token") != self.token:
            return self._send(403, b"forbidden", "text/plain")
        n = int(self.headers.get("Content-Length") or 0)
        try:
            data = json.loads(self.rfile.read(min(n, 1 << 20)) or b"{}")
        except ValueError:
            return self._json(dict(error="bad json"), 400)
        hub = self.hub
        hub.last_seen = time.time()
        if u.path == "/api/run":
            err = start_task(hub, str(data.get("action")), data.get("arg"))
            return self._json(dict(ok=not err, error=err))
        if u.path == "/api/answer":
            with hub.lock:
                if not hub.question or data.get("id") != hub.question.get("id"):
                    return self._json(dict(ok=False, error="no such question"))
                hub.answer = data.get("value")
                hub.answered.set()
            return self._json(dict(ok=True))
        if u.path == "/api/stop":
            stop_event.set()
            hub.log("warn", _("Stop requested: the step stops at a safe point and can be resumed.",
                              "Durdurma istendi: adım güvenli bir noktada durur, sonra devam edilebilir."))
            return self._json(dict(ok=True))
        if u.path == "/api/lang":
            set_lang(str(data.get("lang") or "en"))
            st = core.load_state()
            st["lang"] = lang()
            core.save_state(st)
            return self._json(dict(ok=True, lang=lang()))
        if u.path == "/api/bye":
            # the window is closing (or reloading: then it asks again within a second and nothing happens)
            hub.bye_at = time.time()
            if hub.busy():
                hub.log("warn", _("The window was closed while a step runs: the step goes on in the background and "
                                  "FormatBack quits by itself when it ends. Open FormatBack again to watch it.",
                                  "Bir adım çalışırken pencere kapatıldı: adım arka planda sürüyor, bitince FormatBack "
                                  "kendiliğinden kapanır. İzlemek için FormatBack'ı yeniden aç."))
            return self._json(dict(ok=True))
        if u.path == "/api/quit":
            if hub.task and hub.task.get("running"):
                return self._json(dict(ok=False, error="busy"))
            self._json(dict(ok=True))
            threading.Timer(0.3, lambda: os._exit(0)).start()
            return None
        if u.path == "/api/restart":
            err = restart_self(hub)
            if err:
                return self._json(dict(ok=False, error=err))
            self._json(dict(ok=True))
            threading.Timer(0.5, lambda: os._exit(0)).start()
            return None
        if u.path == "/api/refresh":
            threading.Thread(target=refresh_disks, args=(hub, True), daemon=True).start()
            return self._json(dict(ok=True))
        if u.path == "/api/open":
            what = data.get("what")
            st = core.load_state()
            target = {"logs": core.STATE_DIR, "target": st.get("target_path") or ""}.get(what)
            if what == "erase":
                tp = st.get("target_path") or ""
                cands = [os.path.join(base, name) for base in (tp, core.STATE_DIR) if base
                         for name in (core.ERASE_DIR, core.ERASE_DIR_LEGACY)]
                target = next((c for c in cands if os.path.isdir(c)), "")
            if what in ("case", "selected"):
                c = next((c for c in core.list_cases(st) if c["name"] == data.get("name")), None)
                target = core.results_dir(c["path"])[0] if c else ""
                if target and what == "selected":
                    target = next((os.path.join(target, n) for n in ("SELECTED", "SECILMISLER")
                                   if os.path.isdir(os.path.join(target, n))), target)
            if target and os.path.isdir(target):
                W.open_folder(target)
                return self._json(dict(ok=True))
            return self._json(dict(ok=False, error="not found"))
        return self._json(dict(error="not found"), 404)


# ============================================================================================ server
def serve(demo: bool = False, port: int = 0, token: str | None = None, browser: bool = True,
          replace_pid: int = 0) -> int:
    if replace_pid:
        _replace_old_server(replace_pid)
    if demo:
        from . import demo as D
        D.install()
    os.makedirs(core.STATE_DIR, exist_ok=True)
    st = core.load_state()
    set_lang(st.get("lang") or os.environ.get("FORMATBACK_LANG") or "en")
    hub = Hub(os.path.join(core.STATE_DIR, f"log_{time.strftime('%Y%m%d_%H%M%S')}.txt"))
    set_ui(WebUI(hub))
    token = token or secrets.token_urlsafe(24)
    for _i in range(80):          # after /api/restart the old server may still hold the port for a moment
        try:
            srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
            break
        except OSError:
            if not port:
                raise
            time.sleep(0.25)
    else:
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    Handler.hub, Handler.token, Handler.port = hub, token, port
    info = dict(port=port, token=token, pid=os.getpid(), started=time.time(), version=VERSION, code=CODE)
    with open(os.path.join(core.STATE_DIR, APP_JSON), "w", encoding="utf-8") as f:
        json.dump(info, f)
    hub.log("info", f"FormatBack {VERSION} · {_('administrator', 'yönetici')}: "
                    f"{_('yes', 'evet') if W.is_admin() else _('NO', 'HAYIR')}" + (" · DEMO" if demo else ""))
    refresh_disks(hub, force=True)
    threading.Thread(target=disk_watch, args=(hub,), daemon=True).start()
    url = f"http://127.0.0.1:{port}/?t={token}"
    if browser:
        open_window(url)

    threading.Thread(target=life_watch, args=(hub,), daemon=True).start()
    if sys.stdout:
        print(url, flush=True)
    try:
        srv.serve_forever()
    finally:
        try:
            os.remove(os.path.join(core.STATE_DIR, APP_JSON))
        except OSError:
            pass
    return 0


WINDOW_GRACE = 5            # s after a window said goodbye (a reload comes back sooner)
WINDOW_LOST = 5 * 60        # s without any window request (a hidden window still asks about once a minute)
NO_WINDOW_IDLE = 15 * 60    # s without any request at all, when no window ever connected


def should_quit(hub: Hub, now: float) -> bool:
    """Closing the window quits FormatBack: no hidden administrator process keeps switching disks off. A running
    step (or its open question) keeps it alive; it quits when the step ends and no window came back."""
    if hub.busy():
        return False
    if hub.window_seen is None:
        return now - hub.last_seen > NO_WINDOW_IDLE
    if hub.bye_at and hub.bye_at >= hub.window_seen and now - hub.bye_at > WINDOW_GRACE:
        return True
    return now - hub.window_seen > WINDOW_LOST


def life_watch(hub: Hub) -> None:
    last = time.time()
    while True:
        time.sleep(1)
        now = time.time()
        if now - last > 30:                 # the PC slept: give the window time to wake up and ask again
            hub.window_seen = now if hub.window_seen is not None else None
            hub.last_seen = now
        last = now
        if should_quit(hub, now):
            hub.log("info", _("The window is closed: FormatBack quits.", "Pencere kapandı: FormatBack kapanıyor."))
            time.sleep(0.2)
            os._exit(0)


SERVER_ENTRY = os.path.join(core.ROOT, "windows", "formatback_server.pyw")


def restart_self(hub: Hub) -> str | None:
    """Start a fresh server with the code now on disk and let this one exit (the update path that needs nobody at
    the PC). The new process is this process's child, so it keeps administrator rights without a UAC prompt; it
    takes over the same port and token, so an open window keeps working."""
    if getattr(W, "DEMO", False):
        return "not in demo mode"
    if (hub.task and hub.task.get("running")) or hub.question:
        return "busy"
    exe = sys.executable
    if exe.lower().endswith("python.exe") and os.path.exists(exe[:-10] + "pythonw.exe"):
        exe = exe[:-10] + "pythonw.exe"
    env = dict(os.environ, FORMATBACK_PORT=str(Handler.port), FORMATBACK_TOKEN=Handler.token,
               FORMATBACK_STATE_DIR=core.STATE_DIR)
    hub.log("info", _("Restarting with the program now on disk...", "Diskteki güncel programla yeniden başlıyor..."))
    kw = dict(creationflags=0x00000008 | 0x00000200) if os.name == "nt" else dict(start_new_session=True)
    subprocess.Popen([exe, "-X", "utf8", SERVER_ENTRY, "--replace", str(os.getpid())], cwd=core.ROOT, env=env,
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **kw)
    return None


def _edge() -> str | None:
    for p in (os.path.expandvars(r"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe"),
              os.path.expandvars(r"%ProgramFiles%\Microsoft\Edge\Application\msedge.exe"),
              shutil.which("msedge") or ""):
        if p and os.path.isfile(p):
            return p
    return None


def open_window(url: str) -> None:
    edge = _edge() if os.name == "nt" else None
    if edge:
        # the user's normal Edge profile: a separate --user-data-dir signs in and syncs (extensions, pages)
        subprocess.Popen([edge, f"--app={url}", "--window-size=1360,900"], creationflags=W.NO_WINDOW)
    else:
        import webbrowser
        webbrowser.open(url)


def _busy(info: dict) -> bool:
    import http.client
    try:
        c = http.client.HTTPConnection("127.0.0.1", int(info["port"]), timeout=5)
        c.request("GET", "/api/state", headers={"Host": f"127.0.0.1:{info['port']}", "X-Token": info["token"]})
        st = json.loads(c.getresponse().read() or b"{}")
        c.close()
        return bool((st.get("task") or {}).get("running")) or bool(st.get("question"))
    except (OSError, ValueError, KeyError):
        return True      # unknown: do not replace it


def _replace_old_server(pid: int) -> None:
    """Called in the NEW (elevated) server: end an older, idle FormatBack server that has no /api/quit."""
    if os.name != "nt" or not pid or pid == os.getpid():
        return
    r = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"], capture_output=True,
                       creationflags=W.NO_WINDOW)
    if b"python" in r.stdout.lower():
        subprocess.run(["taskkill", "/PID", str(pid), "/F"], capture_output=True, creationflags=W.NO_WINDOW)


def _ask_quit(info: dict) -> bool:
    """Ask an idle older server to exit (the program was updated). True when it is gone."""
    import http.client
    try:
        c = http.client.HTTPConnection("127.0.0.1", int(info["port"]), timeout=5)
        c.request("POST", "/api/quit", body=b"{}", headers={"Host": f"127.0.0.1:{info['port']}",
                                                             "X-Token": info["token"],
                                                             "Content-Type": "application/json"})
        ok = json.loads(c.getresponse().read() or b"{}").get("ok")
        c.close()
    except (OSError, ValueError, KeyError):
        return False
    if not ok:
        return False
    for _i in range(40):
        time.sleep(0.25)
        if not _alive(info):
            return True
    return False


def _alive(info: dict) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", int(info["port"])), timeout=1):
            return True
    except (OSError, KeyError, ValueError):
        return False


def ensure_shortcut() -> None:
    """One desktop shortcut with the program's icon, created on first launch (Windows only). A shortcut left by
    the old name (DiskSaver, until v1.35) that points into this folder is removed: its target is gone."""
    if os.name != "nt":
        return
    flag = os.path.join(core.STATE_DIR, "shortcut_formatback")
    if os.path.exists(flag):
        return
    pyw = sys.executable
    if pyw.lower().endswith("python.exe") and os.path.exists(pyw[:-10] + "pythonw.exe"):
        pyw = pyw[:-10] + "pythonw.exe"
    script = os.path.join(core.ROOT, "windows", "FormatBack.pyw")
    ico = os.path.join(core.ROOT, "windows", "formatback.ico")
    q = lambda x: x.replace("'", "''")  # noqa: E731
    try:
        subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                        "$d=[Environment]::GetFolderPath('Desktop'); "
                        "$o=Join-Path $d 'Hazen DiskSaver.lnk'; if (Test-Path $o) { "
                        "$t=(New-Object -ComObject WScript.Shell).CreateShortcut($o).Arguments; "
                        f"if ($t -like '*{q(os.path.join(core.ROOT, 'windows'))}*') {{ Remove-Item $o }} }}; "
                        "$l=Join-Path $d 'FormatBack.lnk'; "
                        "if (-not (Test-Path $l)) { $s=(New-Object -ComObject WScript.Shell).CreateShortcut($l); "
                        f"$s.TargetPath='{q(pyw)}'; $s.Arguments='\"{q(script)}\"'; "
                        f"$s.WorkingDirectory='{q(os.path.dirname(script))}'; $s.IconLocation='{q(ico)},0'; "
                        "$s.Description='FormatBack'; $s.Save() }"],
                       capture_output=True, timeout=30, creationflags=W.NO_WINDOW)
        os.makedirs(core.STATE_DIR, exist_ok=True)
        open(flag, "w").close()
    except (OSError, subprocess.SubprocessError):
        pass


def launch() -> int:
    """Normal-user entry point: reuse the running server or start one elevated, then open the window."""
    pj = os.path.join(core.STATE_DIR, APP_JSON)
    replace_pid = 0
    try:
        with open(pj, encoding="utf-8") as f:
            info = json.load(f)
        if _alive(info):
            if info.get("code") == CODE or _busy(info):
                # same program, or an older one in the middle of a step: keep using it
                open_window(f"http://127.0.0.1:{info['port']}/?t={info['token']}")
                return 0
            if not _ask_quit(info):
                replace_pid = int(info.get("pid") or 0)     # an older server without /api/quit
    except (OSError, ValueError):
        pass
    try:
        os.remove(pj)
    except OSError:
        pass
    exe = sys.executable
    if exe.lower().endswith("python.exe") and os.path.exists(exe[:-10] + "pythonw.exe"):
        exe = exe[:-10] + "pythonw.exe"
    entry = os.path.join(core.ROOT, "windows", "formatback_server.pyw")
    args = f'-X utf8 "{entry}"' + (f" --replace {replace_pid}" if replace_pid else "")
    if os.name == "nt":
        r = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, args, core.ROOT, 0)
        if r <= 32:
            ctypes.windll.user32.MessageBoxW(None, "FormatBack needs administrator rights to read disks safely.\n"
                                                   "FormatBack diskleri güvenle okumak için yönetici izni ister.",
                                             "FormatBack", 0x30)
            return 1
    else:
        subprocess.Popen([exe, entry])
    for _i in range(120):
        time.sleep(0.5)
        try:
            with open(pj, encoding="utf-8") as f:
                info = json.load(f)
            if _alive(info):
                open_window(f"http://127.0.0.1:{info['port']}/?t={info['token']}")
                return 0
        except (OSError, ValueError):
            pass
    if os.name == "nt":
        ctypes.windll.user32.MessageBoxW(None, "FormatBack could not start. See windows\\state\\server_error.txt",
                                         "FormatBack", 0x10)
    return 1
