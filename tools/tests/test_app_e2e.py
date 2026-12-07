"""Every button of the app window, pressed in a real browser (headless Chrome/Edge) against the demo backend.

The demo backend fakes the disks (touches nothing real). The whole user path is walked:
language switch, cancel / Esc in dialogs, protection, target, double click, "Recover a new disk" with its phases,
Stop in the middle, Continue on the disk card, report buttons, an error, and the lost-connection banner.

Skipped when no Chrome/Edge/Chromium is installed, or on Windows (the DevTools pipe needs POSIX fds).
The static part (every text key exists in English and Turkish) always runs.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

TOOLS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEB = os.path.join(TOOLS, "winsaver", "web")


def _browser() -> str | None:
    for p in ("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
              "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
              "/Applications/Chromium.app/Contents/MacOS/Chromium",
              shutil.which("google-chrome") or "", shutil.which("chromium") or "",
              shutil.which("chromium-browser") or "", shutil.which("microsoft-edge") or ""):
        if p and os.path.isfile(p):
            return p
    return None


class TextKeys(unittest.TestCase):
    """No button or label may show a raw key: every key used exists in both languages."""

    def test_keys(self):
        with open(os.path.join(WEB, "app.js"), encoding="utf-8") as f:
            js = f.read()
        with open(os.path.join(WEB, "index.html"), encoding="utf-8") as f:
            html = f.read()
        en = js[js.index("    en: {"):js.index("    tr: {")]
        tr = js[js.index("    tr: {"):js.index("  };")]
        key = re.compile(r"(?:^|[\s,{])([a-z][a-z0-9_]*):\s*\"", re.M)
        ken, ktr = set(key.findall(en)), set(key.findall(tr))
        self.assertEqual(ken - ktr, set(), "missing in Turkish")
        self.assertEqual(ktr - ken, set(), "missing in English")
        used = set(re.findall(r'data-i="([a-z0-9_]+)"', html)) | set(re.findall(r'\bt\("([a-z0-9_]+)"\)', js))
        used |= {"now_" + k for k in ("find", "image", "recover", "erase")}
        self.assertEqual(used - ken, set(), "used but not defined")


class _CDP:
    """Minimal Chrome DevTools Protocol client over --remote-debugging-pipe (stdlib only)."""

    def __init__(self, exe: str, profile: str):
        r_in, self._w = os.pipe()      # we write -> browser fd 3
        self._r, w_out = os.pipe()     # browser fd 4 -> we read

        def child():
            a, b = os.dup(r_in), os.dup(w_out)        # out of the way first: the pipe ends may BE fds 3/4
            a2, b2 = os.dup2(a, 200), os.dup2(b, 201)
            os.dup2(a2, 3)
            os.dup2(b2, 4)
        self.proc = subprocess.Popen(
            [exe, "--headless=new", "--remote-debugging-pipe", "--no-first-run", "--no-default-browser-check",
             "--disable-gpu", "--disable-extensions", f"--user-data-dir={profile}", "--window-size=1360,900",
             "about:blank"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            close_fds=False, preexec_fn=child)
        os.close(r_in)
        os.close(w_out)
        self._id = 0
        self._res: dict[int, dict] = {}
        self._cv = threading.Condition()
        threading.Thread(target=self._reader, daemon=True).start()
        tid = self.call("Target.createTarget", url="about:blank")["targetId"]
        self.session = self.call("Target.attachToTarget", targetId=tid, flatten=True)["sessionId"]
        self.call("Page.enable", session=True)
        self.call("Runtime.enable", session=True)

    def _reader(self):
        buf = b""
        while True:
            try:
                ch = os.read(self._r, 1 << 16)
            except OSError:
                return
            if not ch:
                return
            buf += ch
            while b"\0" in buf:
                msg, buf = buf.split(b"\0", 1)
                m = json.loads(msg)
                if "id" in m:
                    with self._cv:
                        self._res[m["id"]] = m
                        self._cv.notify_all()

    def call(self, method, session=False, timeout=30, **params):
        with self._cv:
            self._id += 1
            i = self._id
        m = dict(id=i, method=method, params=params)
        if session:
            m["sessionId"] = self.session
        os.write(self._w, json.dumps(m).encode() + b"\0")
        with self._cv:
            if not self._cv.wait_for(lambda: i in self._res, timeout):
                raise TimeoutError(method)
            r = self._res.pop(i)
        if "error" in r:
            raise RuntimeError(f"{method}: {r['error']}")
        return r.get("result", {})

    def js(self, expr):
        r = self.call("Runtime.evaluate", session=True, expression=expr, awaitPromise=True, returnByValue=True)
        if r.get("exceptionDetails"):
            raise RuntimeError(f"JS error in {expr!r}: {r['exceptionDetails']}")
        return r["result"].get("value")

    def close(self):
        try:
            self.call("Browser.close", timeout=5)
        except Exception:  # noqa: BLE001
            pass
        try:
            self.proc.wait(10)
        except subprocess.TimeoutExpired:
            self.proc.kill()


# helpers injected into the page (DOM only: exactly what a person can see and press)
HELPERS = r"""
window.E = {
  q: (s) => document.querySelector(s),
  act: (a) => document.querySelector(`[data-act="${a}"]`),
  state(a) { const b = this.act(a); return !b ? "missing" : b.disabled ? "disabled" : "enabled"; },
  why(a) { const b = this.act(a); return b ? b.title : null; },
  click(a) { const b = this.act(a); if (!b) return "missing"; if (b.disabled) return "disabled: " + b.title; b.click(); return "ok"; },
  modal() { const m = document.getElementById("modal"); if (m.hidden) return null;
    return { title: qtitle.textContent, text: qtext.textContent,
             word: (qbody.querySelector("input.word") || {}).placeholder || "",
             kind: qbody.querySelector("input.word") ? (qbody.querySelector(".wordlab") ? "confirm" : "text")
                   : qbody.querySelector(".opts") ? "choose" : "local",
             multi: !!qbody.querySelector("input[type=checkbox]"),
             options: [...qbody.querySelectorAll(".opt")].map((o) => o.textContent) }; },
  answer(policy) {
    const m = this.modal(); if (!m) return null;
    if (m.kind === "confirm") { const i = qbody.querySelector("input.word"); i.value = m.word;
      i.dispatchEvent(new Event("input")); }
    else if (m.kind === "choose") {
      const opts = [...qbody.querySelectorAll(".opt")];
      const pick = opts.filter((o) => m.multi ? policy.multi.some((p) => o.textContent.includes(p))
                                              : o.textContent.includes(policy.single));
      (pick.length ? pick : [opts[0]]).forEach((o) => o.querySelector("input").click());
    }
    if (qok.disabled) return "ok-disabled";
    qok.click(); return m.title;
  },
  now: () => document.getElementById("now").textContent,
  task: () => ({ title: tasktitle.textContent, meta: taskmeta.textContent, result: result.hidden ? "" : result.className,
                 stop: !stopbtn.hidden, phases: [...phases.querySelectorAll("li")].map((l) => l.className + ":" + l.textContent),
                 phasesHidden: phases.hidden }),
  cases: () => [...document.querySelectorAll(".case")].map((c) => ({ name: c.dataset.case,
            pills: [...c.querySelectorAll(".pill")].map((p) => p.className + ":" + p.textContent),
            acts: [...c.querySelectorAll("[data-act]")].map((b) => b.dataset.act) })),
};
"""

POLICY = {"single": "DEMOUSB00004", "multi": ["Demo SATA SSD", "Demo NVMe SSD 2"]}


@unittest.skipIf(os.name == "nt", "DevTools pipe needs POSIX file descriptors")
@unittest.skipUnless(_browser(), "no Chrome / Edge / Chromium installed")
class EveryButton(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="ds-e2e-")
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        cls.port = s.getsockname()[1]
        s.close()
        env = dict(os.environ, FORMATBACK_DEMO_RESET="1", PYTHONPATH=TOOLS)
        code = ("import sys; from winsaver import app; "
                f"app.serve(demo=True, port={cls.port}, token='e2e', browser=False)")
        cls.server = subprocess.Popen([sys.executable, "-X", "utf8", "-c", code], cwd=TOOLS, env=env,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", cls.port), 0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        cls.b = _CDP(_browser(), os.path.join(cls.tmp, "profile"))
        cls.b.call("Page.navigate", session=True, url=f"http://127.0.0.1:{cls.port}/?t=e2e")
        cls.wait_js(cls, "document.readyState === 'complete' && !!document.querySelector('[data-step]')", 20)
        cls.b.js(HELPERS)

    @classmethod
    def tearDownClass(cls):
        cls.b.close()
        if cls.server.poll() is None:
            cls.server.kill()
            cls.server.wait()
        shutil.rmtree(cls.tmp, ignore_errors=True)
        shutil.rmtree(os.path.join(tempfile.gettempdir(), f"formatback-demo-{cls.server.pid}"), ignore_errors=True)

    # ------------------------------------------------------------------ tools
    def wait_js(self, expr, timeout=20.0):
        t0 = time.time()
        while time.time() - t0 < timeout:
            v = self.b.js(expr)
            if v:
                return v
            time.sleep(0.15)
        raise AssertionError(f"timed out waiting for: {expr}")

    def run_dialogs(self, until, timeout=120.0, stop_when=None):
        """Answer every dialog with POLICY until `until` (JS) is true."""
        t0, titles = time.time(), []
        while time.time() - t0 < timeout:
            if self.b.js(until):
                return titles
            if stop_when and self.b.js(stop_when):
                return titles
            r = self.b.js(f"E.answer({json.dumps(POLICY)})")
            if r:
                titles.append(r)
            time.sleep(0.2)
        raise AssertionError(f"timed out; dialogs so far: {titles}; now: {self.b.js('E.now()')}")

    def idle(self):
        return "!document.querySelector('.spin') && !E.modal()"

    # ------------------------------------------------------------------ the walk (one ordered story)
    def test_walk(self):
        b = self.b
        # 1. first screen: only protection can be done; the wizard button says why it is grey
        self.assertIn("protection", b.js("E.now()").lower())
        self.assertEqual(b.js("E.state('newdisk')"), "disabled")
        self.assertIn("protection", b.js("E.why('newdisk')").lower())
        self.assertEqual(b.js("E.state('protect')"), "enabled")

        # 2. language switch both ways
        b.js("document.getElementById('lang-tr').click()")
        self.wait_js("document.getElementById('newdisk').textContent.includes('Disk kurtar')")
        self.assertIn("korumayı", b.js("E.now()").lower())
        b.js("document.getElementById('lang-en').click()")
        self.wait_js("document.getElementById('newdisk').textContent.includes('Recover a disk')")

        # 3. Cancel in a dialog stops the step cleanly and the button works again
        self.assertEqual(b.js("E.click('protect')"), "ok")
        self.wait_js("!!E.modal()")
        b.js("qcancel.click()")
        self.wait_js("E.task().result.includes('stopped')")
        self.wait_js("E.state('protect') === 'enabled'")

        # 4. Esc also cancels
        self.assertEqual(b.js("E.click('protect')"), "ok")
        self.wait_js("!!E.modal()")
        b.js("document.dispatchEvent(new KeyboardEvent('keydown', {key: 'Escape'}))")
        self.wait_js("E.task().result.includes('stopped')")

        # 5. protection on for real
        self.wait_js("E.state('protect') === 'enabled'")
        self.assertEqual(b.js("E.click('protect')"), "ok")
        self.run_dialogs("E.task().result.includes('ok') && !document.querySelector('[data-act=\"protect\"]')")
        self.assertIn("target", b.js("E.now()").lower())
        self.assertIn("target", b.js("E.why('newdisk')").lower())

        # 6. target
        self.assertEqual(b.js("E.click('target')"), "ok")
        self.run_dialogs("E.task().result.includes('ok') && !document.querySelector('[data-act=\"target\"]')")
        self.wait_js("E.state('newdisk') === 'enabled'")

        # 7. double click starts ONE task
        b.js("(() => { const x = document.getElementById('newdisk'); x.click(); x.click(); x.click(); })()")
        self.wait_js("!!E.modal() || !!document.querySelector('.spin')")
        time.sleep(1.5)
        log = self.b.js("[...document.querySelectorAll('#log .ln.k-step .x')].map(l => l.textContent)")
        self.assertEqual(log.count("▶ Recover a new disk"), 1, log)

        # 8. the wizard shows its phases; Stop in the middle of the image
        # (wait for the case card too: right after IMAGE is answered the case folder may not exist yet)
        self.run_dialogs("E.task().phases.some(p => p.startsWith('cur') && p.includes('Image')) && !E.modal()"
                         " && !!document.querySelector('.spin') && E.cases().some(c => c.name === 'DISK01')")
        self.assertIn("✓", self.b.js("E.task().phases[0]"))
        self.assertIn("Step 2 of 3", self.b.js("E.task().meta"))
        self.assertIn("keep the disk connected", self.b.js("E.now()").lower())
        b.js("stopbtn.click()")
        self.wait_js("!!E.modal() && E.modal().kind === 'local'")
        b.js("qok.click()")
        self.wait_js("E.task().result.includes('stopped')", 60)
        cases = b.js("E.cases()")
        self.assertEqual([c["name"] for c in cases], ["DISK01"])
        self.assertIn("continue:DISK01", cases[0]["acts"])
        self.assertIn("DISK01", b.js("E.now()"))

        # 9. Continue on the disk card finishes the image and the recovery
        self.assertEqual(b.js("E.click('continue:DISK01')"), "ok")
        self.run_dialogs("E.task().result.includes('ok') && " + self.idle(), timeout=600)
        cases = b.js("E.cases()")
        self.assertIn("report:DISK01", cases[0]["acts"], cases)
        self.assertTrue(all(p.startswith("pill done") for p in cases[0]["pills"]), cases)
        self.assertTrue(all(p.startswith("done:") for p in b.js("E.task().phases")), b.js("E.task().phases"))
        self.assertIn("recover a disk", b.js("E.now()").lower())

        # 10. the report is served
        ok = b.js(f"fetch('/report/DISK01/REPORT.html?t=e2e').then(r => r.status)")
        self.assertEqual(ok, 200)

        # 10a. the results view: numbers, years and real photo thumbnails from the recovered files; Esc closes it
        self.assertEqual(b.js("E.click('results:DISK01')"), "ok")
        self.wait_js("!document.getElementById('resmodal').hidden")
        tiles = b.js("[...document.querySelectorAll('#resbody .tile b')].map(x => x.textContent)")
        self.assertEqual(len(tiles), 4)
        # the demo disk's files are random bytes, so none passes the check: the view says so instead of a grid
        self.assertEqual(tiles, ["0", "0", "0", "0"])
        self.assertIn("no personal files", b.js("document.getElementById('resbody').textContent").lower())
        self.assertEqual(b.js("E.click('results:DISK01')"), "ok")          # opening twice is harmless
        b.js("document.dispatchEvent(new KeyboardEvent('keydown', {key: 'Escape'}))")
        self.wait_js("document.getElementById('resmodal').hidden")

        # 10b. a finished disk can be checked again (new version installed): only the recovery step runs
        self.assertIn("continue:DISK01", cases[0]["acts"], cases)
        before = b.js("E.task().meta")
        self.assertEqual(b.js("E.click('continue:DISK01')"), "ok")
        self.wait_js("E.task().meta !== %s" % json.dumps(before))        # a new task, not the finished one
        self.run_dialogs("E.task().result.includes('ok') && " + self.idle(), timeout=600)
        self.assertIn("report:DISK01", b.js("E.cases()")[0]["acts"])

        # 11. an error is shown in plain sight (the self-test needs real Windows)
        b.js("document.querySelector('details.tools').open = true")
        self.assertEqual(b.js("E.click('selftest')"), "ok")
        self.run_dialogs("E.task().result.includes('error')", timeout=60)
        self.assertIn("stopped", b.js("E.now()").lower())

        # 12. every remaining enabled button responds (no dead buttons)
        for act in ("unprotect",):
            self.wait_js("E.state('%s') === 'enabled'" % act)
            self.assertEqual(b.js(f"E.click('{act}')"), "ok")
            self.wait_js("!!E.modal() || E.task().result !== ''")
            if b.js("E.modal()"):
                b.js("qcancel.click()")
            self.wait_js(self.idle())

        # 13. the server goes away: a banner, and every action button is grey with a reason
        self.server.kill()
        self.server.wait()
        self.wait_js("!document.getElementById('offline').hidden", 15)
        self.assertEqual(b.js("E.state('newdisk')"), "disabled")
        self.assertIn("connection", b.js("E.now()").lower())
