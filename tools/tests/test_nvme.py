"""NVMe Sanitize structures (winsaver/nvme.py): what goes to Windows and what comes back, byte by byte."""
import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from winsaver import nvme as N  # noqa: E402


def identify(sanicap=0b011, model="Example NVMe 1TB", serial="SN0001"):
    d = bytearray(4096)
    d[4:24] = serial.ljust(20).encode()
    d[24:64] = model.ljust(40).encode()
    d[64:72] = b"1B2QJXD7"
    d[328:332] = sanicap.to_bytes(4, "little")
    return bytes(d)


class Structures(unittest.TestCase):
    def test_ioctl_codes(self):
        ctl = lambda dev, fn, method, access: (dev << 16) | (access << 14) | (fn << 2) | method  # noqa: E731
        self.assertEqual(N.IOCTL_STORAGE_QUERY_PROPERTY, ctl(0x2D, 0x500, 0, 0))
        self.assertEqual(N.IOCTL_STORAGE_REINITIALIZE_MEDIA, ctl(0x2D, 0x590, 0, 2))

    def test_query_layout(self):
        q = N.identify_query()
        self.assertEqual(len(q), 8 + 40 + 4096)
        self.assertEqual(struct.unpack_from("<II", q, 0), (49, 0))           # adapter protocol property, standard
        self.assertEqual(struct.unpack_from("<6I", q, 8), (3, 1, 1, 0, 40, 4096))   # NVMe, identify, CNS 1

    def test_answer(self):
        out = struct.pack("<II", 1, 48) + struct.pack("<10I", 3, 1, 1, 0, 40, 4096, 0, 0, 0, 0) + identify()
        c = N.parse_identify_answer(out)
        self.assertEqual((c["model"], c["serial"], c["firmware"]), ("Example NVMe 1TB", "SN0001", "1B2QJXD7"))
        self.assertEqual((c["crypto"], c["block"], c["overwrite"]), (True, True, False))
        with self.assertRaises(ValueError):
            N.parse_identify_answer(out[:30])

    def test_method_choice(self):
        self.assertEqual(N.best_method(N.parse_identify(identify(0b011))), "crypto")
        self.assertEqual(N.best_method(N.parse_identify(identify(0b010))), "block")
        self.assertIsNone(N.best_method(N.parse_identify(identify(0b100))))     # overwrite only: not offered
        self.assertIsNone(N.best_method(None))

    def test_log_pages(self):
        q = N.log_query(N.LOG_HEALTH)
        self.assertEqual(struct.unpack_from("<6I", q, 8), (3, 2, 2, 0, 40, 512))    # NVMe, log page, 02h, 512 B
        h = bytearray(512)
        h[0] = 0; h[1:3] = (273 + 45).to_bytes(2, "little"); h[3] = 100; h[5] = 7
        h[48:64] = (2_000_000).to_bytes(16, "little")
        h[128:144] = (1234).to_bytes(16, "little"); h[160:176] = (3).to_bytes(16, "little")
        out = struct.pack("<II", 1, 48) + struct.pack("<10I", 3, 2, 2, 0, 40, 512, 0, 0, 0, 0) + bytes(h)
        hl = N.parse_health(N.answer_data(out))
        self.assertEqual((hl["temperature"], hl["available_spare"], hl["percentage_used"], hl["power_on_hours"],
                          hl["media_errors"]), (45, 100, 7, 1234, 3))
        self.assertEqual(hl["data_written_bytes"], 2_000_000 * 512_000)
        # Sanitize Status: SPROG 65535, SSTAT = completed (1) + Global Data Erased (bit 8)
        lg = N.parse_sanitize_log((65535).to_bytes(2, "little") + (0x101).to_bytes(2, "little") + bytes(508))
        self.assertEqual((lg["state"], lg["ok"], lg["global_data_erased"], lg["progress"]), ("completed", True, True, 65535))
        lg = N.parse_sanitize_log((0).to_bytes(2, "little") + (3).to_bytes(2, "little") + bytes(508))
        self.assertEqual((lg["state"], lg["ok"]), ("failed", False))

    def test_reinitialize_input(self):
        self.assertEqual(N.reinitialize_input("crypto", 3600), struct.pack("<IIII", 16, 16, 3600, 2))
        self.assertEqual(N.reinitialize_input("block", 60), struct.pack("<IIII", 16, 16, 60, 1))
        with self.assertRaises(KeyError):
            N.reinitialize_input("overwrite", 60)


if __name__ == "__main__":
    unittest.main()
