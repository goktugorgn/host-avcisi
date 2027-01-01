from dataclasses import replace
from datetime import datetime
from ipaddress import IPv4Address as IP
from pathlib import Path
import json
import tempfile
import unittest
from unittest.mock import Mock, patch

from avci import integration, preferences, reports
from avci.coverage import Inventory, PortScope
from avci.identity import MOVED
from avci.integrity import Integrity
from avci.model import Device, compare, select, scope
from avci.options import ScanOptions
from avci.suggestions import POSSIBLE, Suggestion, propose
from avci.timeline import Timeline
from avci.tui import App, _display_change


class SuggestionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.a = Device(IP("192.0.2.10"), "DOSYA-01.example.", ports=(80, 443), title="Dosya Yönetimi")
        self.b = replace(self.a, ip=IP("192.0.2.30"), name="dosya-01.example")
        self.options = ScanOptions()
        self.start = 1735700000

    def rows(self, *devices):
        return Inventory(devices, PortScope("custom", "80,443"), integrity=Integrity.finished("192.0.2.0/24"))

    def automatic(self):
        before = self.rows(self.a)
        before.timeline = Timeline.advance(None, before, self.start, self.options)
        path = reports.save(self.folder, "CSV", before, script=True)
        stamp = datetime.fromtimestamp(self.start).strftime("%Y%m%d-%H%M%S")
        path.rename(self.folder / f"host-avcisi-betik-{stamp}-example.csv")
        after = self.rows(self.b)
        after.timeline = integration.capture_history(after, self.options, self.folder, self.start + 120)
        return after

    def test_unique_name_support_and_no_implicit_merge(self):
        changes = compare([self.a], [self.b])
        self.assertEqual([c.status for c in changes], ["Doğrulanamadı", POSSIBLE])
        candidate = changes[-1]
        self.assertIsNone(candidate.old)
        self.assertIn("Yüksek", _display_change(candidate, False))
        self.assertEqual(candidate.new.suggestion.sources, (self.a.ip,))
        self.assertIn("HTTP başlığı eşleşiyor", candidate.new.suggestion.reasons)
        weak = replace(self.b, title="", ports=())
        self.assertEqual(propose([self.a], [weak])[weak.ip].level, "Düşük")
        self.assertFalse(propose([self.a], [replace(self.b, name="")]))
        self.assertFalse(propose([self.a], [self.a, self.b]))

    def test_ambiguous_conflicts_and_scope(self):
        other = replace(self.a, ip=IP("192.0.2.11"))
        hint = propose([self.a, other], [self.b])[self.b.ip]
        self.assertFalse(hint.reviewable)
        self.assertEqual(hint.level, "Belirsiz")
        a = replace(self.a, mac="02:00:00:00:00:01")
        b = replace(self.b, mac="02:00:00:00:00:02")
        self.assertFalse(propose([a], [b]))
        self.assertEqual(compare([a], [replace(b, mac=a.mac)])[0].status, MOVED)
        self.assertTrue(propose([a], [self.b]))
        self.assertFalse(propose(self.rows(self.a), Inventory([self.b], integrity=Integrity.finished("192.0.2.0/25"))))
        timeout = self.rows(self.b)
        timeout.unconfirmed = ({"ip": str(self.a.ip), "timed_out": True},)
        self.assertFalse(propose([self.a], timeout))

    def test_tls_and_os(self):
        a = replace(self.a, name="", tls="files.example", deep_host={"os": [{"name": "Linux"}]})
        b = replace(self.b, name="", tls="files.example", deep_host={"os": [{"name": "Windows"}]})
        self.assertEqual(propose([a], [b])[b.ip].level, "Çelişkili")
        self.assertFalse(propose([replace(a, tls="*.example")], [replace(b, tls="*.example")]))
        b = replace(b, deep_host=a.deep_host)
        self.assertEqual(propose([a], [b])[b.ip].level, "Orta")

    def test_automatic_report_formats_and_filter(self):
        rows = self.automatic()
        self.assertEqual(set(rows.timeline.entries), {self.a.ip, self.b.ip})
        self.assertEqual(rows.timeline.entries[self.b.ip].seen, 1)
        for fmt in ("CSV", "JSON", "HTML"):
            path = reports.save(self.folder, fmt, rows)
            data = path.read_text()
            for text in ("Yüksek", "Hostname eşleşiyor", "dosya-01.example"):
                self.assertIn(text, data)
            if fmt != "HTML":
                self.assertEqual(reports.load(path)[0].suggestion, rows[0].suggestion)
                self.assertEqual(App(path).changes[0].status, POSSIBLE)
            filtered = select(rows, scope(str(self.b.ip)))
            self.assertNotIn(str(self.a.ip), reports.save(self.folder, fmt, filtered).read_text())
        self.assertNotIn("previous_ip", json.loads(reports.save(self.folder, "JSON", rows).read_text())["devices"][0])

    def test_approval_is_explicit_and_preserves_original(self):
        path = reports.save(self.folder, "CSV", self.automatic())
        original = path.read_bytes()
        app = App(path)
        app.screen = Mock()
        app.switch(2)
        with patch("avci.tui.dialogs.details") as dialog:
            app.detail()
            self.assertIn("Kimlik güveni", str(dialog.call_args))
        for choice in (None, 0):
            with patch("avci.tui.dialogs.choose", return_value=choice), patch.object(Timeline, "join_confirmed") as join:
                app.handle("j")
                join.assert_not_called()
            self.assertEqual(len(app.devices.timeline.entries), 2)
        with patch("avci.tui.dialogs.choose", return_value=1):
            app.handle("j")
        self.assertEqual(app.changes[0].status, MOVED)
        self.assertEqual(set(app.devices.timeline.entries), {self.b.ip})
        self.assertEqual(app.devices.timeline.entries[self.b.ip].seen, 2)
        saved = reports.save(self.folder, "JSON", app.rows)
        self.assertEqual(App(saved).changes[0].status, MOVED)
        self.assertEqual(path.read_bytes(), original)

    def test_settings_and_legacy_comparison(self):
        current = reports.save(self.folder, "JSON", [self.b])
        old = reports.save(self.folder, "CSV", [self.a])
        app = App(current)
        app.open_file(old, reference=True)
        self.assertEqual(app.changes[-1].status, POSSIBLE)
        self.assertIn("Yüksek", integration.export_csv(self.folder, app.rows).read_text())
        app.options = replace(app.options, report_suggestions=False)
        self.assertIsNone(app.export_inventory(app.rows)[0].suggestion)
        self.assertIsNotNone(app.rows[0].suggestion)
        app.options = replace(app.options, show_suggestions=False)
        app.refresh()
        self.assertEqual(app.changes[-1].status, "Eklendi")
        path = self.folder / "settings.json"
        preferences.save(path, replace(app.options, identity_suggestions=False))
        app = App(current, settings_path=path)
        app.open_file(old, reference=True)
        self.assertIsNone(app.rows[0].suggestion)

    def test_hidden_report_still_has_local_suggestions(self):
        rows = self.automatic()
        rows[0] = replace(rows[0], suggestion=None)
        path = reports.save(self.folder, "CSV", rows, script=True)
        settings = self.folder / "settings.json"
        preferences.save(settings, replace(self.options, report_suggestions=False))
        app = App(path, settings_path=settings)
        self.assertEqual(app.changes[0].status, POSSIBLE)
        self.assertIsNone(app.export_inventory(app.rows)[0].suggestion)
        self.assertEqual(app.devices.timeline, rows.timeline)

    def test_explicit_approval_with_baseline(self):
        path = reports.save(self.folder, "CSV", self.automatic())
        app = App(path)
        app.open_file(reports.save(self.folder, "JSON", [self.a]), reference=True)
        app.screen = Mock()
        app.row = next(i for i, c in enumerate(app.changes) if c.status == POSSIBLE)
        with patch("avci.tui.dialogs.choose", return_value=1):
            app.handle("j")
        self.assertEqual([c.status for c in app.changes], [MOVED])
        self.assertEqual(app.rows[0].previous_ip, self.a.ip)

    def test_invalid_saved_reasons(self):
        with self.assertRaises(ValueError):
            Suggestion.read(dict(sources=["192.0.2.1"], level="Yüksek", reasons=["bad\x1b"]))
