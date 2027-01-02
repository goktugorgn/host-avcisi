import json
from ipaddress import IPv4Address
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from avci import bridge, deep, integration, reports
from avci.coverage import Inventory
from avci.integrity import Integrity
from avci.metrics import ScanMetrics
from avci.model import Device, compare, scope, select
from avci.tui import App, _display_change
from tests.environment import isolated_env


class IntegrityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.known = Device(IPv4Address("192.0.2.7"), ports=(443,))
        self.info = Integrity.finished("192.0.2.0/24")

    def test_missing_is_inconclusive_even_after_completed_run(self):
        for current in ([], Inventory(integrity=self.info), Inventory(integrity=Integrity.finished("192.0.2.7", True))):
            change, = compare([self.known], current)
            self.assertEqual(change.status, "Doğrulanamadı")
            self.assertIn("kayıt yok", _display_change(change, False))
            self.assertTrue(change.missing_record)
            self.assertFalse(change.port_notes)
        self.assertEqual(compare([], [self.known])[0].status, "Eklendi")

    def test_original_scope_and_filtered_empty_export(self):
        rows = select(Inventory([self.known], integrity=self.info), scope("192.0.2.128/25"))
        for path in (integration.export_csv(self.folder, rows), reports.save(self.folder, "JSON", rows)):
            loaded = reports.load(path)
            self.assertEqual(loaded.integrity, rows.integrity)
            for before, after in (([self.known], loaded), (loaded, [self.known])):
                self.assertEqual(compare(before, after)[0].status, "Kapsam dışı")
            self.assertTrue(select(loaded, scope("192.0.2.0/25")).integrity.empty)
        outside = Inventory(integrity=Integrity.finished("198.51.100.0/24"))
        self.assertEqual(compare([self.known], outside)[0].status, "Kapsam dışı")

    def test_partial_summary_and_baseline_counts_stay_separate(self):
        hosts = [{"ip": "192.0.2.1", "ports": [], "timed_out": True},
                 {"ip": "192.0.2.2", "ports": []}]
        rows = Inventory([Device(IPv4Address("192.0.2.3")), Device(IPv4Address("192.0.2.4"))],
                         unconfirmed=hosts, integrity=self.info)
        path = reports.save(self.folder, "JSON", rows)
        info = json.loads(path.read_text())["scan_integrity"]
        self.assertEqual((info["state"], info["confirmed"], info["timed_out"], info["unconfirmed"]),
                         ("partial", 2, 1, 1))
        saved = reports.save(self.folder, "CSV", reports.load(path))
        app = App(saved)
        app.screen = Mock()
        app.reference = self.folder / "old.csv"
        app.baseline = [self.known] + [Device(IPv4Address(h["ip"])) for h in hosts]
        app.refresh()
        with patch("avci.tui.dialogs.details") as details:
            app.dashboard()
        lines = dict(details.call_args.args[2])
        self.assertEqual(lines["Tarama bütünlüğü"], "Kısmi")
        self.assertEqual(lines["Fark · kaydı olmayan"], "1")
        self.assertEqual(lines["Zaman aşımı"], "1")
        self.assertEqual(lines["Diğer doğrulanamayan"], "1")
        html = reports.save(self.folder, "HTML", app.rows).read_text()
        for text in ("Tarama bütünlüğü", "Kısmi", "192.0.2.0/24"):
            self.assertIn(text, html)
        filtered = select(app.rows, scope("192.0.2.3"))
        self.assertEqual(filtered.integrity.state, "partial")
        self.assertEqual(filtered.integrity.record(filtered)["timed_out"], 0)

    def test_normal_report_and_legacy(self):
        with isolated_env(self.folder, HOST_AVCISI_REPORT_TARGET="192.0.2.7/24"), patch("builtins.print"):
            bridge.finish(b"", True, self.folder, metrics=ScanMetrics(123))
        self.assertEqual(reports.load(next(self.folder.glob("*.csv"))).integrity, self.info)
        legacy = self.folder / "legacy.csv"
        legacy.write_text("IP\n192.0.2.8\n")
        self.assertEqual(Integrity.of(reports.load(legacy)).state, "unknown")

    def test_error_in_merged_xml_and_invalid_metadata(self):
        xml = self.folder / "partial.xml"
        xml.write_text('<nmaprun><runstats><finished exit="error"/></runstats></nmaprun>')
        self.assertTrue(deep.merge_reports([xml], "192.0.2.7")["incomplete"])
        for field in ({"state": "wrong"}, {"state": "completed", "target": "invalid"}):
            path = self.folder / "bad.json"
            path.write_text(json.dumps({"devices": [], "scan_integrity": field}))
            with self.assertRaises(ValueError):
                reports.load(path)
