from ipaddress import IPv4Address
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from avci import integration, reports
from avci.coverage import Inventory, PortScope
from avci.model import Device, compare, scope, select
from avci.tui import App, _display_change
from tests.environment import child_env


class CoverageTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)

    def inventory(self, ports, selected):
        device = Device(IPv4Address("192.0.2.1"), ports=ports)
        return Inventory([device], PortScope("custom", selected))

    def test_completed_normal_report_keeps_selected_ports(self):
        fields = ("192.0.2.1", "", "", "80", "", "", "", "", "")
        subprocess.run([sys.executable, "-I", str(integration.ROOT / "avci" / "bridge.py"),
                        "finish", "1", "custom", "80,443"],
                       input="".join(value + "\0" for value in fields), text=True,
                       env=child_env(self.folder), capture_output=True, check=True)
        path, = integration.history(self.folder / "Documents" / "host_avcisi")
        rows = reports.load(path)
        self.assertEqual(rows[0].ports, (80,))
        self.assertEqual(rows.port_scope, PortScope("custom", "80,443"))

    def test_scope_survives_filter_and_export_even_for_empty_results(self):
        source = self.inventory((80,), "79-81,80,443")
        self.assertEqual(source.port_scope.numbers, {79, 80, 81, 443})
        for mask in ("192.0.2.1", "192.0.2.2"):
            rows = select(source, scope(mask))
            csv = integration.export_csv(self.folder, rows)
            js = reports.save(self.folder, "JSON", rows)
            for path in (csv, js):
                result = reports.load(path)
                self.assertEqual(result.port_scope, source.port_scope)
                self.assertEqual(result, rows)
            self.assertEqual(json.loads(js.read_text())["tcp_scope"], source.port_scope.record())
            html = reports.save(self.folder, "HTML", rows).read_text()
            self.assertIn("Özel liste · 4 TCP", html)
            self.assertIn("79-81,80,443", html)

    def test_scope_changes_are_not_reported_as_port_changes(self):
        old = self.inventory((22, 443), "22,443")
        new = self.inventory((443,), "443")
        app = App(reports.save(self.folder, "CSV", new))
        app.open_file(reports.save(self.folder, "JSON", old), reference=True)
        change, = app.changes
        self.assertEqual(change.status, "Kapsam")
        self.assertEqual(_display_change(change, False), "Şimdi kapsam dışı 22")
        reverse, = compare(new, old)
        self.assertEqual(reverse.port_notes, (("Önce kapsam dışı", "22"),))

    def test_mixed_scope_and_observed_changes(self):
        old = self.inventory((22, 80, 443), "22,80,443")
        new = self.inventory((443, 8080), "79-81,443,8080")
        change, = compare(old, new)
        self.assertEqual(change.status, "Değişti")
        self.assertEqual(change.port_notes, (("Şimdi kapsam dışı", "22"),
                                             ("Şimdi açık görülmedi", "80"),
                                             ("Önce kapsam dışı", "8080")))
        change, = compare(old, list(new))
        self.assertIn(("Şimdi kapsam bilinmiyor", "22,80"), change.port_notes)

    def test_invalid_scope_does_not_replace_active_report(self):
        app = App(reports.save(self.folder, "CSV", self.inventory((22,), "22")))
        path = self.folder / "bad.csv"
        for value in ("0", "10-2", "65536", "text", "22\n192.0.2.2,custom,23"):
            path.write_text("IP,PORT_MODE,TCP_SCOPE\n192.0.2.1,custom," + value)
            with self.assertRaises(ValueError):
                app.open_file(path)
            self.assertEqual(app.rows.port_scope.ports, "22")
