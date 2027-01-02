from dataclasses import replace
from datetime import datetime
from ipaddress import IPv4Address
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from avci import bridge, integration, preferences, reports, routes
from avci.coverage import DeepSettings, Inventory, PortScope
from avci.integrity import Integrity
from avci.metrics import ScanMetrics
from avci.model import Device, compare, history_changes, select, scope
from avci.options import ScanOptions, validate_options
from avci.timeline import BACK, LEFT, Timeline
from avci.tui import App, _display_change
from tests.environment import isolated_env


class TimelineTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.start = 1735700000
        self.opts = ScanOptions()
        self.ip = IPv4Address("192.0.2.7")
        self.pc = Device(self.ip, mac="02:00:00:00:00:07", ports=(80,))
        self.ports = PortScope("custom", "80,443")
        self.info = Integrity.finished("192.0.2.0/24")

    def rows(self, *devices, **kwargs):
        return Inventory(devices, self.ports, integrity=self.info, **kwargs)

    def store(self, rows, seconds):
        path = reports.save(self.folder, "CSV", rows, script=True)
        stamp = datetime.fromtimestamp(self.start + seconds).strftime("%Y%m%d-%H%M%S")
        return path.rename(self.folder / f"host-avcisi-betik-{stamp}-test.csv")

    def capture(self, rows, seconds):
        rows.timeline = integration.capture_history(rows, self.opts, self.folder, self.start + seconds)
        return rows

    def test_both_thresholds_reopen_and_return(self):
        first = self.rows(self.pc)
        self.store(first, 0)
        self.store(self.rows(), 30)
        self.store(self.rows(), 60)
        early = self.capture(self.rows(), 86399)
        self.assertEqual(compare(first, early)[0].status, "Doğrulanamadı")
        lost = self.capture(self.rows(), 86400)
        self.assertEqual(compare(first, lost)[0].status, LEFT)
        path = self.store(lost, 86400)
        for _ in range(2):
            app = App(path)
            self.assertFalse(app.rows)
            change, = app.changes
            self.assertEqual(change.status, LEFT)
            self.assertIn("3 kayıp", _display_change(change, False))
            self.assertFalse(change.port_notes)
            self.assertEqual(app.total, 0)
        back = self.capture(self.rows(self.pc), 86500)
        change, = compare(lost, back)
        self.assertEqual(change.status, BACK)
        self.assertFalse(compare(back, back))
        self.assertFalse(compare(lost, lost))
        self.assertEqual((change.history.seen, change.history.misses), (2, 0))
        self.assertEqual(change.history.first, self.start)
        self.store(back, 86500)
        again = self.capture(self.rows(self.pc), 86600)
        self.assertEqual(history_changes(again), [])
        self.assertEqual(again.timeline.entries[self.ip].seen, 3)

    def test_only_comparable_complete_reports_count(self):
        self.store(self.rows(self.pc), 0)
        for i, row in enumerate((
            self.rows(unconfirmed=[{"ip": str(self.ip), "timed_out": True, "ports": []}]),
            self.rows(deep_settings=DeepSettings("balanced", False)),
            Inventory(port_scope=self.ports, integrity=replace(self.info, low_traffic=True)),
            Inventory(port_scope=self.ports, integrity=Integrity.finished("192.0.2.0/25")),
            Inventory(port_scope=PortScope("custom", "80"), integrity=self.info),
            select(self.rows(), scope("192.0.2.7")),
            Inventory(port_scope=self.ports, integrity=replace(self.info, history_enabled=False)),
            Inventory(port_scope=self.ports), self.rows()), 1):
            self.store(row, i)
        self.store(self.rows(self.pc), 100000)
        current = self.capture(self.rows(), 90000)
        self.assertEqual(current.timeline.entries[self.ip].misses, 2)
        self.assertFalse(history_changes(current))
        self.store(current, 90000)
        partial = self.capture(self.rows(unconfirmed=[{"ip": str(self.ip), "timed_out": True}]), 91000)
        self.assertEqual(partial.timeline.entries[self.ip].misses, 2)
        self.assertEqual(compare([self.pc], partial)[0].status, "Zaman aşımı")

    def test_mac_replacement_and_known_return(self):
        self.store(self.rows(self.pc), 0)
        self.store(self.rows(), 60)
        changed = self.capture(self.rows(replace(self.pc, mac="02:00:00:00:00:08")), 120)
        self.assertFalse(history_changes(changed))
        self.assertEqual(changed.timeline.entries[self.ip].seen, 1)
        back = self.capture(self.rows(replace(self.pc, mac="02-00-00-00-00-07")), 120)
        self.assertEqual(history_changes(back)[0].status, BACK)

    def test_report_roundtrip_and_scope(self):
        self.opts = ScanOptions(history_misses="1", history_hours="0")
        self.store(self.rows(self.pc), 0)
        current = self.capture(self.rows(), 60)
        self.store(current, 60)
        back = self.capture(self.rows(self.pc), 120)
        for rows, expected in ((current, LEFT), (back, BACK)):
            for fmt in ("CSV", "JSON", "HTML"):
                path = reports.save(self.folder, fmt, rows)
                self.assertIn(expected, path.read_text())
                if fmt != "HTML":
                    restored = reports.load(path)
                    self.assertEqual(restored.timeline, rows.timeline)
                    self.assertEqual(history_changes(restored)[0].status, expected)
                filtered = select(rows, scope("192.0.2.20"))
                self.assertNotIn(str(self.ip), reports.save(self.folder, fmt, filtered).read_text())

    def test_settings_recompute_disable_and_persist(self):
        self.store(self.rows(self.pc), 0)
        path = self.store(self.capture(self.rows(), 3600), 3600)
        settings = self.folder / "settings.json"
        app = App(path, settings_path=settings)
        app.screen = Mock()
        self.assertFalse(app.changes)
        options = ScanOptions(history_misses="1", history_hours="1")
        with patch("avci.tui.dialogs.scan_settings", return_value=options):
            app.settings()
        self.assertEqual(app.changes[0].status, LEFT)
        self.assertEqual(App(path, settings_path=settings).changes[0].status, LEFT)
        disabled = replace(options, track_history=False)
        preferences.save(settings, disabled)
        reopened = App(path, settings_path=settings)
        self.assertFalse(reopened.changes)
        self.assertIsNone(reopened.rows.timeline)
        self.assertIsNone(integration.capture_history(self.rows(), disabled, self.folder))
        for field in (dict(history_misses="0"), dict(history_hours="-1")):
            with self.assertRaises(ValueError):
                validate_options(ScanOptions(**field))

    def test_normal_report_uses_ui_thresholds(self):
        self.store(self.rows(self.pc), 0)
        with isolated_env(self.folder, HOST_AVCISI_REPORT_TARGET="192.0.2.0/24", HOST_AVCISI_HISTORY_POLICY="1,1,0"), \
             patch("avci.integration.default_folder", return_value=self.folder), patch("builtins.print"):
            bridge.finish(b"", True, port_scope=self.ports, metrics=ScanMetrics(123))
        saved = next(p for p in self.folder.glob("*.csv") if not p.name.endswith("-test.csv"))
        self.assertEqual(history_changes(reports.load(saved))[0].status, LEFT)

    def test_route_warning_freezes_existing_misses_before_csv_save(self):
        import json
        self.store(self.rows(self.pc), 0)
        self.store(self.capture(self.rows(), 3600), 3600)
        warning = routes.NetworkHealth("inconsistent", continued=True)
        with isolated_env(self.folder, HOST_AVCISI_REPORT_TARGET="192.0.2.0/24",
                        HOST_AVCISI_REPORT_HEALTH=json.dumps(warning.record()),
                        HOST_AVCISI_HISTORY_POLICY="1,2,0"), \
             patch("avci.integration.default_folder", return_value=self.folder), patch("builtins.print"):
            bridge.finish(b"", True, port_scope=self.ports, metrics=ScanMetrics(123))
        saved = next(p for p in self.folder.glob("*.csv") if not p.name.endswith("-test.csv"))
        rows = reports.load(saved)
        self.assertEqual(rows.health, warning)
        self.assertEqual(rows.timeline.entries[self.ip].misses, 1)
        self.assertFalse(rows.timeline.complete)
        self.assertEqual(rows.integrity.state, "partial")
        self.assertFalse(history_changes(rows))
        normal = Timeline.advance(rows.timeline, self.rows(), rows.timeline.at + 1, self.opts)
        self.assertEqual(normal.entries[self.ip].misses, 2)

    def test_invalid_history(self):
        data = self.capture(self.rows(self.pc), 60).timeline.record()
        data["entries"][str(self.ip)]["misses"] = -1
        with self.assertRaises(ValueError):
            Timeline.read(data)
