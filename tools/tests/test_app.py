"""The FormatBack app server (winsaver.app) in demo mode, in its own process: security checks and one full
question/answer round trip. Touches no real disk."""
import http.client
import json
import os
import socket
import subprocess
import sys
import time
import unittest

TOOLS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class _Server(unittest.TestCase):
    extra_env: dict = {}

    @classmethod
    def setUpClass(cls):
        cls.port, cls.token = _free_port(), "test-token-123"
        env = dict(os.environ, PYTHONPATH=TOOLS, FORMATBACK_LANG="en", FORMATBACK_DEMO_RESET="1", **cls.extra_env)
        cls.proc = subprocess.Popen([sys.executable, "-X", "utf8", "-m", "winsaver", "app", "--demo", "--port",
                                     str(cls.port), "--token", cls.token, "--no-browser"], cwd=TOOLS, env=env,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", cls.port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        import shutil
        import tempfile
        cls.proc.terminate()
        cls.proc.wait(10)
        shutil.rmtree(os.path.join(tempfile.gettempdir(), f"formatback-demo-{cls.proc.pid}"), ignore_errors=True)

    def req(self, method, path, body=None, token=True, host=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        h = {"Host": host or f"127.0.0.1:{self.port}"}
        if token:
            h["X-Token"] = self.token
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        c.request(method, path, body=data, headers=h)
        r = c.getresponse()
        out = r.read()
        c.close()
        return r.status, out

    def state(self):
        st, out = self.req("GET", "/api/state")
        self.assertEqual(st, 200)
        return json.loads(out)

    def wait_question(self, after=None):
        for _ in range(100):
            q = self.state()["question"]
            if q and (after is None or q["id"] != after):
                return q
            time.sleep(0.2)
        self.fail("no question")

    def wait_task(self):
        for _ in range(600):
            s = self.state()
            if s["task"] and not s["task"]["running"]:
                return s
            time.sleep(0.2)
        self.fail("task did not end")


class AppServer(_Server):
    def test_restart_refused_in_demo(self):
        st, out = self.req("POST", "/api/restart", {})
        self.assertEqual(json.loads(out)["ok"], False)

    def test_security(self):
        self.assertEqual(self.req("GET", "/api/state", token=False)[0], 403)
        self.assertEqual(self.req("GET", "/api/state", host="evil.example:80")[0], 403)     # DNS rebinding
        self.assertEqual(self.req("POST", "/api/run", {"action": "protect"}, token=False)[0], 403)
        self.assertEqual(self.req("GET", f"/?t={self.token}")[0], 200)
        st, body = self.req("GET", f"/?t={self.token}")
        self.assertIn(b'name="ds-token"', body)
        self.assertEqual(self.req("GET", "/report/DISK01/..%2F..%2Fstate%2Fstate.json")[0], 404)

    def test_protect_round_trip(self):
        s = self.state()
        self.assertTrue(s["demo"])
        self.assertFalse(s["protect"])
        system = [d for d in s["disks"] if "system" in d["roles"]]
        self.assertEqual(len(system), 1)
        self.assertEqual(self.req("POST", "/api/run", {"action": "protect"})[0], 200)
        q = None
        for _ in range(50):
            q = self.state()["question"]
            if q:
                break
            time.sleep(0.2)
        self.assertEqual(q["kind"], "choose")
        values = [o["value"] for o in q["options"]]
        self.assertNotIn(str(system[0]["number"]), values)            # the system disk is never offered
        usb = next(d for d in s["disks"] if d["bus"] == "USB")
        self.assertEqual(json.loads(self.req("POST", "/api/answer", {"id": q["id"], "value": [str(usb["number"])]})[1])["ok"], True)
        for _ in range(50):
            q2 = self.state()["question"]
            if q2 and q2["id"] != q["id"]:
                break
            time.sleep(0.2)
        self.assertEqual(q2["kind"], "confirm")
        self.assertEqual(q2["word"], "PROTECT")
        self.req("POST", "/api/answer", {"id": q2["id"], "value": "koru"})          # wrong word: cancelled
        for _ in range(50):
            s = self.state()
            if not s["task"]["running"]:
                break
            time.sleep(0.2)
        self.assertEqual(s["task"]["result"], "stopped")
        self.assertFalse(s["protect"])
        src = next(d for d in s["disks"] if d["bus"] == "USB")
        self.assertTrue(src["offline"])                                # but the source was switched off at once
        self.assertIn("source", src["roles"])


class EraseFlow(_Server):
    """Secure erase in the demo: only safe disks are offered, the word is bound to the disk's serial, the demo disk
    reads back as zeros and a report is written."""


    def test_erase(self):
        import shutil
        import tempfile
        s = self.state()
        usb = next(d for d in s["disks"] if d["bus"] == "USB")
        self.req("POST", "/api/run", {"action": "protect"})
        q = self.wait_question()
        self.req("POST", "/api/answer", {"id": q["id"], "value": [str(usb["number"])]})
        q2 = self.wait_question(q["id"])
        self.req("POST", "/api/answer", {"id": q2["id"], "value": "PROTECT"})
        self.assertEqual(self.wait_task()["task"]["result"], "ok")

        self.assertEqual(self.req("POST", "/api/run", {"action": "erase"})[0], 200)
        q = self.wait_question()
        self.assertEqual(q["kind"], "choose")
        nums = [o["value"].split("|")[0] for o in q["options"]]
        sysd = next(d for d in s["disks"] if "C" in d["letters"])
        self.assertNotIn(str(sysd["number"]), nums)                    # the system disk: never offered
        self.assertIn(str(usb["number"]), nums)
        for o in q["options"]:                                          # your own disks: offered, clearly marked
            self.assertEqual("yours, in use" in o["label"], o["value"].split("|")[0] != str(usb["number"]), o)
        opt = next(o for o in q["options"] if o["value"].startswith(f"{usb['number']}|"))
        self.req("POST", "/api/answer", {"id": q["id"], "value": [opt["value"]]})
        q2 = self.wait_question(q["id"])
        self.assertEqual(q2["kind"], "confirm")
        self.assertEqual(q2["word"], "ERASE-0004")                      # last 4 of serial DEMOUSB00004
        self.assertTrue(q2["danger"])
        self.req("POST", "/api/answer", {"id": q2["id"], "value": "ERASE-0004"})
        s = self.wait_task()
        self.assertEqual(s["task"]["result"], "ok", s["task"])
        root = os.path.join(tempfile.gettempdir(), f"formatback-demo-{self.proc.pid}")
        with open(os.path.join(root, f"disk{usb['number']}.img"), "rb") as f:
            while True:
                b = f.read(1 << 20)
                if not b:
                    break
                self.assertEqual(b.count(0), len(b))
        reps = os.listdir(os.path.join(root, "state", "ERASE_REPORTS"))
        self.assertEqual(len([r for r in reps if r.endswith(".html")]), 2)     # full + listing copy
        disk = next(d for d in self.state()["disks"] if d["number"] == usb["number"])
        self.assertTrue(disk["offline"] and disk["readonly"])          # switched off again afterwards

        # the erase is listed with its two reports; the listing copy hides the serial; nothing else is served
        er = self.state()["erases"]
        self.assertEqual([(e["serial"], e["status"]) for e in er], [("DEMOUSB00004", "CLEARED")])
        self.assertTrue(er[0]["report"].endswith(".html") and er[0]["listing"].endswith("_listing.html"))
        st, body = self.req("GET", "/erase/" + er[0]["listing"])
        self.assertEqual(st, 200)
        self.assertNotIn(b"DEMOUSB00004", body)
        self.assertIn(b"0004", body)
        for bad in ("..%2Fstate.json", "ERASE_X_1.json", "%2E%2E%2F%2E%2E%2Fstate%2Fstate.json"):
            self.assertEqual(self.req("GET", "/erase/" + bad)[0], 404, bad)
        # reports deleted: made again from the saved log (and the snapshot taken before erasing)
        shutil.rmtree(os.path.join(root, "state", "ERASE_REPORTS"))
        self.assertIsNone(self.state()["erases"][0]["report"])
        self.req("POST", "/api/run", {"action": "erasereport", "arg": er[0]["key"]})
        self.assertEqual(self.wait_task()["task"]["result"], "ok")
        er2 = self.state()["erases"][0]
        self.assertEqual((er2["report"], er2["listing"]), (er[0]["report"], er[0]["listing"]))
        st, body = self.req("GET", "/erase/" + er2["report"])
        self.assertIn(b"DEMOUSB00004", body)
        self.assertIn(b"Generic External", body)                        # model from the snapshot, not guessed

        # the way back: give the erased disk to Windows with a chosen letter and name
        self.assertEqual(self.req("POST", "/api/run", {"action": "release"})[0], 200)
        q = self.wait_question()
        self.assertEqual([o["value"].split("|")[0] for o in q["options"]], ["DEMOUSB00004"])   # only the erased one
        self.req("POST", "/api/answer", {"id": q["id"], "value": [q["options"][0]["value"]]})
        q2 = self.wait_question(q["id"])
        letters = [o["value"] for o in q2["options"]]
        self.assertEqual(q2["default"], letters[0])
        self.assertNotIn("C", letters)
        self.assertNotIn("E", letters)                                  # in use by another disk
        self.req("POST", "/api/answer", {"id": q2["id"], "value": ["H"]})
        q3 = self.wait_question(q2["id"])
        self.assertEqual(q3["kind"], "text")
        self.req("POST", "/api/answer", {"id": q3["id"], "value": "Satilik Disk"})
        q4 = self.wait_question(q3["id"])                               # nothing happens before the typed word
        self.assertEqual((q4["kind"], q4["word"]), ("confirm", "RELEASE"))
        self.assertEqual(dict(q4["rows"])["Drive letter"], "H:")
        self.assertTrue(next(d for d in self.state()["disks"] if d["number"] == usb["number"])["offline"])
        self.req("POST", "/api/answer", {"id": q4["id"], "value": "RELEASE"})
        s = self.wait_task()
        self.assertEqual(s["task"]["result"], "ok", s["task"])
        time.sleep(4)                                                   # the disk watcher runs every 3 s
        disk = next(d for d in self.state()["disks"] if d["number"] == usb["number"])
        self.assertFalse(disk["offline"] or disk["readonly"])          # protection leaves it alone now
        self.assertEqual(disk["letters"], ["H"])
        self.assertEqual(disk["roles"], ["released"])
        self.assertEqual(disk["vols"][0]["label"], "Satilik Disk")


class NvmeSanitize(_Server):
    """An NVMe drive is offered the drive's own Sanitize; every sample sector must change; the report says Purge."""
    extra_env = {"FORMATBACK_DEMO_NVME": "1"}

    def test_sanitize(self):
        s = self.state()
        nv = next(d for d in s["disks"] if d["bus"] == "NVMe" and d["serial"] == "DEMOUSB00004")
        self.req("POST", "/api/run", {"action": "protect"})
        q = self.wait_question()
        self.req("POST", "/api/answer", {"id": q["id"], "value": [str(nv["number"])]})
        q2 = self.wait_question(q["id"])
        self.req("POST", "/api/answer", {"id": q2["id"], "value": "PROTECT"})
        self.assertEqual(self.wait_task()["task"]["result"], "ok")
        self.req("POST", "/api/run", {"action": "erase"})
        q = self.wait_question()
        opt = next(o for o in q["options"] if o["value"].startswith(f"{nv['number']}|"))
        self.req("POST", "/api/answer", {"id": q["id"], "value": [opt["value"]]})
        q2 = self.wait_question(q["id"])
        self.assertEqual(q2["kind"], "choose")                         # Sanitize or overwrite
        self.assertIsNone(q2["default"])                                # never chosen for the person
        self.assertEqual([o["value"] for o in q2["options"]], ["overwrite", "sanitize"])
        self.assertIn("Crypto Erase", q2["options"][1]["label"])
        self.req("POST", "/api/answer", {"id": q2["id"], "value": ["sanitize"]})
        q3 = self.wait_question(q2["id"])
        self.assertEqual(q3["word"], "ERASE-0004")
        self.assertIn("experimental", dict(q3["rows"])["Method"])
        self.assertEqual(q3["action"], "Erase disk")
        self.req("POST", "/api/answer", {"id": q3["id"], "value": "ERASE-0004"})
        s = self.wait_task()
        self.assertEqual(s["task"]["result"], "ok", s["task"])
        er = s["erases"][0]
        self.assertEqual(er["status"], "PURGED")
        st, body = self.req("GET", "/erase/" + er["report"])
        self.assertIn(b"Purge (NIST SP 800-88 Rev. 2)", body)
        self.assertRegex(body, rb"(\d+) sample sectors marked before; \1 changed, 0 unchanged")
        self.assertIn(b"completed", body)                                # the drive's own sanitize log
        self.assertIn(b"by the drive itself", body)
        self.assertIn(b"NVMe Sanitize (Crypto Erase)", body)
        disk = next(d for d in self.state()["disks"] if d["number"] == nv["number"])
        self.assertTrue(disk["offline"] and disk["readonly"])

        # erased again by overwriting: the earlier erase and its report stay in the list
        self.req("POST", "/api/run", {"action": "erase"})
        q = self.wait_question()
        opt = next(o for o in q["options"] if o["value"].startswith(f"{nv['number']}|"))
        self.req("POST", "/api/answer", {"id": q["id"], "value": [opt["value"]]})
        q2 = self.wait_question(q["id"])
        self.req("POST", "/api/answer", {"id": q2["id"], "value": ["overwrite"]})
        q3 = self.wait_question(q2["id"])
        self.req("POST", "/api/answer", {"id": q3["id"], "value": "ERASE-0004"})
        s = self.wait_task()
        self.assertEqual(s["task"]["result"], "ok", s["task"])
        er2 = s["erases"]
        self.assertEqual([e["status"] for e in er2], ["CLEARED", "PURGED"])
        self.assertEqual(er2[1]["report"], er["report"])
        self.assertNotEqual(er2[0]["report"], er["report"])
        # the Sanitize report made again from its log still describes Sanitize
        self.req("POST", "/api/run", {"action": "erasereport", "arg": er2[1]["key"]})
        self.assertEqual(self.wait_task()["task"]["result"], "ok")
        st, body = self.req("GET", "/erase/" + self.state()["erases"][1]["report"])
        self.assertIn(b"NVMe Sanitize (Crypto Erase)", body)


class NvmeSanitizeIgnored(NvmeSanitize):
    """A drive that reports Sanitize done but erased nothing must never be reported as erased."""
    extra_env = {"FORMATBACK_DEMO_NVME": "1", "FORMATBACK_DEMO_SANITIZE_NOOP": "1"}

    def test_sanitize(self):
        s = self.state()
        nv = next(d for d in s["disks"] if d["serial"] == "DEMOUSB00004")
        self.req("POST", "/api/run", {"action": "protect"})
        q = self.wait_question()
        self.req("POST", "/api/answer", {"id": q["id"], "value": [str(nv["number"])]})
        q2 = self.wait_question(q["id"])
        self.req("POST", "/api/answer", {"id": q2["id"], "value": "PROTECT"})
        self.wait_task()
        self.req("POST", "/api/run", {"action": "erase"})
        q = self.wait_question()
        opt = next(o for o in q["options"] if o["value"].startswith(f"{nv['number']}|"))
        self.req("POST", "/api/answer", {"id": q["id"], "value": [opt["value"]]})
        q2 = self.wait_question(q["id"])
        self.req("POST", "/api/answer", {"id": q2["id"], "value": ["sanitize"]})
        q3 = self.wait_question(q2["id"])
        self.req("POST", "/api/answer", {"id": q3["id"], "value": "ERASE-0004"})
        s = self.wait_task()
        self.assertIn("NOT fully erased (FAILED)", s["task"]["message"])
        self.assertEqual(s["erases"][0]["status"], "FAILED")


class OwnDiskErase(_Server):
    """One of YOUR disks (online, with letters) can be erased: it is offered marked as yours, switched off for Windows
    only after its word, erased by overwriting, and can then become the target."""
    extra_env = {"FORMATBACK_DEMO_NVME": "1"}

    def test_own_disk(self):
        s = self.state()
        own = next(d for d in s["disks"] if d["serial"] == "DEMOUSB00004")
        self.req("POST", "/api/run", {"action": "protect"})
        q = self.wait_question()
        self.req("POST", "/api/answer", {"id": q["id"], "value": []})        # no disk to recover: all are yours
        q2 = self.wait_question(q["id"])
        self.req("POST", "/api/answer", {"id": q2["id"], "value": "PROTECT"})
        self.assertEqual(self.wait_task()["task"]["result"], "ok")
        disk = next(d for d in self.state()["disks"] if d["number"] == own["number"])
        self.assertEqual(disk["roles"], ["safe"])
        self.assertFalse(disk["offline"])

        self.req("POST", "/api/run", {"action": "erase"})
        q = self.wait_question()
        opt = next(o for o in q["options"] if o["value"].startswith(f"{own['number']}|"))
        self.assertIn("yours, in use", opt["label"])
        self.req("POST", "/api/answer", {"id": q["id"], "value": [opt["value"]]})
        q2 = self.wait_question(q["id"])
        self.assertIsNone(q2["default"])
        disk = next(d for d in self.state()["disks"] if d["number"] == own["number"])
        self.assertFalse(disk["offline"])                                # nothing happens before the word
        self.req("POST", "/api/answer", {"id": q2["id"], "value": ["overwrite"]})
        q3 = self.wait_question(q2["id"])
        self.assertEqual(q3["word"], "ERASE-0004")
        rows = dict(q3["rows"])
        self.assertEqual(rows["In Windows as"], "F:, G:")
        self.assertIn("switched off for Windows", rows["Before erasing"])
        self.assertEqual(rows["Serial"], "DEMOUSB00004")
        self.req("POST", "/api/answer", {"id": q3["id"], "value": "ERASE-0004"})
        s = self.wait_task()
        self.assertEqual(s["task"]["result"], "ok", s["task"])
        self.assertEqual([(e["serial"], e["status"]) for e in s["erases"]], [("DEMOUSB00004", "CLEARED")])
        disk = next(d for d in s["disks"] if d["number"] == own["number"])
        self.assertTrue(disk["offline"] and disk["readonly"])
        self.assertNotIn("safe", disk["roles"])
        time.sleep(4)                                                    # the disk watcher leaves it switched off
        disk = next(d for d in self.state()["disks"] if d["number"] == own["number"])
        self.assertTrue(disk["offline"])

        # the erased disk can become the target (it is no longer recorded as yours)
        self.req("POST", "/api/run", {"action": "target"})
        q = self.wait_question()
        self.assertIn(str(own["number"]), [o["value"] for o in q["options"]])
        self.req("POST", "/api/answer", {"id": q["id"], "value": [str(own["number"])]})
        q2 = self.wait_question(q["id"])
        self.assertEqual(q2["word"], "TARGET")
        self.req("POST", "/api/answer", {"id": q2["id"], "value": "TARGET"})
        s = self.wait_task()
        self.assertEqual(s["task"]["result"], "ok", s["task"])
        self.assertTrue(s["target"]["split"])
        self.assertEqual([(m["serial"], m["name"]) for m in s["target"]["members"]],
                         [("DEMOUSB00004", "Demo NVMe on adapter")])

        # a disk in the target is not offered for erasing, and the question says why and what to do
        self.req("POST", "/api/run", {"action": "erase"})
        q = self.wait_question()
        self.assertNotIn("DEMOUSB00004", " ".join(o["value"] for o in q["options"]))
        self.assertIn("Demo NVMe on adapter", q["text"])
        self.assertIn("Split the target first", q["text"])
        self.assertIn("Selecting a disk changes nothing", q["text"])
        self.req("POST", "/api/answer", {"id": q["id"], "value": None})     # Cancel
        self.wait_task()

        # split: the disk comes back on its own, recorded as yours (the disk watcher leaves it on)
        self.req("POST", "/api/run", {"action": "restore"})
        q = self.wait_question()
        self.assertEqual(q["word"], "SPLIT")
        self.req("POST", "/api/answer", {"id": q["id"], "value": "SPLIT"})
        s = self.wait_task()
        self.assertEqual(s["task"]["result"], "ok", s["task"])
        self.assertIsNone(s["target"])
        time.sleep(4)
        disk = next(d for d in self.state()["disks"] if d["serial"] == "DEMOUSB00004")
        self.assertEqual(disk["roles"], ["safe"])
        self.assertFalse(disk["offline"])


class WindowClose(_Server):
    """Closing the app window quits the server (no hidden administrator process keeps switching disks off);
    a reload does not."""

    def win(self, path):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        c.request("GET", path, headers={"Host": f"127.0.0.1:{self.port}", "X-Token": self.token, "X-DS-Window": "1"})
        r = c.getresponse()
        r.read()
        c.close()
        return r.status

    def test_reload_stays_close_quits(self):
        self.assertEqual(self.win(f"/?t={self.token}"), 200)
        self.req("POST", "/api/bye", {})
        time.sleep(0.5)
        self.assertEqual(self.win("/api/state"), 200)                   # a reload: the window is back
        time.sleep(7)
        self.assertIsNone(self.proc.poll())
        self.req("POST", "/api/bye", {})                                # now it really closes
        self.proc.wait(15)
        self.assertEqual(self.proc.returncode, 0)


class Life(unittest.TestCase):
    """When the server quits by itself."""

    def hub(self):
        sys.path.insert(0, TOOLS)
        from winsaver import app
        h = app.Hub(None)
        return app, h

    def test_rules(self):
        app, h = self.hub()
        t = h.last_seen
        self.assertFalse(app.should_quit(h, t + 60))                    # no window yet: the old 15-minute rule
        self.assertTrue(app.should_quit(h, t + app.NO_WINDOW_IDLE + 1))
        h.window_seen = t
        self.assertFalse(app.should_quit(h, t + 60))
        self.assertTrue(app.should_quit(h, t + app.WINDOW_LOST + 1))     # the window vanished without a word
        h.bye_at = t + 1
        self.assertFalse(app.should_quit(h, t + 3))                     # grace for a reload
        self.assertTrue(app.should_quit(h, t + 1 + app.WINDOW_GRACE + 1))
        h.window_seen = t + 2                                           # it came back
        self.assertFalse(app.should_quit(h, t + 10))
        h.bye_at = t + 3
        h.task = dict(running=True)
        self.assertFalse(app.should_quit(h, t + 3600))                  # a running step keeps it alive
        h.task = dict(running=False)
        h.question = dict(id=1)
        self.assertFalse(app.should_quit(h, t + 3600))
        h.question = None
        self.assertTrue(app.should_quit(h, t + 3600))                   # step ended, window gone: quit


class Restart(unittest.TestCase):
    """POST /api/restart: the real (non-demo) server starts its successor from the code on disk, which takes over
    the same port and token, so an agent can update the app without anybody at the PC."""

    def test_restart_keeps_port_and_token(self):
        import shutil
        import tempfile
        sd = tempfile.mkdtemp(prefix="ds-restart-")
        port, token = _free_port(), "restart-token-1"
        env = dict(os.environ, FORMATBACK_STATE_DIR=sd, FORMATBACK_PORT=str(port), FORMATBACK_TOKEN=token,
                   FORMATBACK_LANG="en")
        entry = os.path.join(os.path.dirname(TOOLS), "windows", "formatback_server.pyw")
        p = subprocess.Popen([sys.executable, "-X", "utf8", entry], env=env, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)

        def call(method, path, body=None):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c.request(method, path, body=json.dumps(body).encode() if body is not None else None,
                      headers={"Host": f"127.0.0.1:{port}", "X-Token": token, "Content-Type": "application/json"})
            r = c.getresponse()
            out = json.loads(r.read() or b"{}")
            c.close()
            return out

        def pid_in_file():
            try:
                with open(os.path.join(sd, "app.json"), encoding="utf-8") as f:
                    return json.load(f).get("pid")
            except (OSError, ValueError):
                return None
        new_pid = None
        try:
            for _ in range(100):
                if pid_in_file() == p.pid:
                    break
                time.sleep(0.1)
            self.assertEqual(pid_in_file(), p.pid)
            self.assertIn("version", call("GET", "/api/state"))
            self.assertTrue(call("POST", "/api/restart")["ok"])
            p.wait(10)                                            # the old server exits by itself
            for _ in range(150):
                new_pid = pid_in_file()
                if new_pid and new_pid != p.pid:
                    try:
                        if "version" in call("GET", "/api/state"):
                            break
                    except OSError:
                        pass
                time.sleep(0.1)
            self.assertNotEqual(new_pid, p.pid)
            self.assertIn("version", call("GET", "/api/state"))     # same port, same token
        finally:
            if p.poll() is None:
                p.kill()
            if new_pid and new_pid != p.pid:
                try:
                    os.kill(new_pid, 9)
                except OSError:
                    pass
            shutil.rmtree(sd, ignore_errors=True)

if __name__ == "__main__":
    unittest.main()
