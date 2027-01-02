from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from avci import bridge, deep, reports


class EvidenceTests(unittest.TestCase):
    def test_dns_only_round_trip(self):
        for mixed in (False, True):
            with self.subTest(mixed=mixed), TemporaryDirectory() as folder:
                rows = [("192.0.2.1", "-", "53")]
                if mixed:
                    rows += [("192.0.2.2", "02:aa:bb:cc:dd:ee", "53"),
                             ("192.0.2.3 (dns.example)", "-", "53"),
                             ("192.0.2.4", "-", "53,443")]
                payload = "".join("\0".join([ip, mac, "-", ports, "", "", "", "", ""]) + "\0"
                                  for ip, mac, ports in rows)
                with redirect_stdout(StringIO()):
                    bridge.finish(payload.encode(), True, Path(folder))
                saved = reports.load(next(Path(folder).glob("*.csv")))
                self.assertEqual(len(saved), len(rows) - 1)
                loaded = reports.load(reports.save(Path(folder), "JSON", saved))
                self.assertEqual(loaded.unconfirmed, saved.unconfirmed)
                [(ip, reason)] = deep.unconfirmed_rows(loaded)
                self.assertEqual(ip, "192.0.2.1")
                self.assertIn("53/TCP", reason)
