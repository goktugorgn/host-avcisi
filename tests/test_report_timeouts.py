import json
import tempfile
import unittest
from ipaddress import IPv4Address
from unittest.mock import Mock, patch

from avci import deep, dialogs, integration, reports, scanner
from avci.coverage import DeepSettings, Inventory
from avci.model import Device, compare, scope, select
from avci.options import ScanOptions, sections_for
from avci.tui import App, _display_change


class ReportTimeoutTests(unittest.TestCase):
    def test_timeout_round_trip_and_both_diff_directions(self):
        xml = """<nmaprun><host timedout="true"><status state="up"/>
        <address addrtype="ipv4" addr="192.0.2.7"/></host>
        <host timedout="true"><status state="down"/>
        <address addrtype="ipv4" addr="192.0.2.8"/><ports>
        <port portid="80" protocol="tcp"><state state="open"/></port></ports></host></nmaprun>"""
        rows = deep.devices_from_report(deep.parse_xml(xml, "example"))
        self.assertEqual(len(rows), 0)
        self.assertEqual(len(rows.unconfirmed), 2)
        rows.deep_settings = DeepSettings("balanced", True)
        known = [Device(IPv4Address("192.0.2.7"), ports=(80,))]
        with tempfile.TemporaryDirectory() as folder:
            csv = integration.export_csv(folder, rows)
            loaded = reports.load(csv)
            self.assertEqual(loaded.unconfirmed, rows.unconfirmed)
            self.assertEqual(loaded.deep_settings, rows.deep_settings)
            filtered = select(loaded, scope("192.0.2.7"))
            self.assertEqual(len(filtered.unconfirmed), 1)
            loaded = reports.load(reports.save(folder, "JSON", filtered))
            for before, after, side in ((known, loaded, "Güncel"), (loaded, known, "Önceki")):
                change, = compare(before, after)
                self.assertEqual(change.status, "Zaman aşımı")
                self.assertIn(side, _display_change(change, False))
                self.assertFalse(change.port_notes)
            self.assertEqual(compare(known, [])[0].status, "Doğrulanamadı")
            html = reports.save(folder, "HTML", loaded).read_text()
            self.assertIn("Zaman aşımı", html)
            self.assertIn(rows.deep_settings.label, html)

    def test_settings_survive_empty_export_and_legacy_is_unknown(self):
        with tempfile.TemporaryDirectory() as folder:
            self.assertIsNone(reports.load(reports.save(folder, "CSV", [])).deep_settings)
            for fmt in ("CSV", "JSON"):
                settings = DeepSettings("balanced", False)
                source = Inventory([Device(IPv4Address("192.0.2.1"))], deep_settings=settings)
                for rows in (source, select(source, scope("192.0.2.2"))):
                    saved = reports.save(folder, fmt, rows)
                    self.assertEqual(reports.load(saved).deep_settings, settings)
                    if fmt == "JSON":
                        self.assertIs(json.loads(saved.read_text())["timeout_limits"], False)

    @patch("avci.widgets.curses.has_colors", return_value=False)
    def test_minimum_terminal_progress_hint_and_labels(self, _colors):
        app = App()
        screen = app.screen = Mock()
        screen.getmaxyx.return_value = (21, 68)
        screen.getch.return_value = -1
        plan = scanner.deep_plan("192.0.2.1", options=ScanOptions(timeout_limits=True))
        app.scan_tick(plan, "", 0)
        self.assertTrue(any(plan.deep_settings.label in call.args[2] for call in screen.addstr.call_args_list))
        keys = [k for _, group in sections_for("auto") for k in group]
        for profile in ("balanced", "aggressive", "low_trace"):
            painted = {}
            screen.erase.side_effect = painted.clear
            screen.addstr.side_effect = lambda y, x, text, attr: painted.update({(y, x): text.strip()})
            screen.get_wch.side_effect = ["\t"] * keys.index("timeout_limits") + ["\x1b"]
            seen = set()
            def check():
                for (y, x), text in painted.items():
                    if x == 9 and text.startswith("Nmap ") and "NSE" not in text:
                        self.assertEqual(painted[y, 4], "T+X" if profile == "balanced" else "T")
                        seen.add(text)
            screen.refresh.side_effect = check
            dialogs.scan_settings(screen, ScanOptions(speed_profile=profile))
            self.assertEqual(len(seen), 2)
            self.assertTrue(painted[17, 4].endswith("sınırlar."))
