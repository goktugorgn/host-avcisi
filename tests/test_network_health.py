"""Simulated local route decisions only."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from avci import deep, dialogs, reports, routes, scanner
from avci.coverage import Inventory
from avci.integrity import Integrity
from avci.model import Device, select
from avci.model import scope
from avci.options import ScanOptions
from avci.tui import App

NET = scope("192.168.2.0/24")
FIRST = routes.Route(str(NET), "192.168.2.1", "direct", "en0")
VIA = routes.Route("192.168.2.128/32", "192.168.2.128", "routed", "en0", gateway=FIRST.address)


@patch("avci.routes.local.interfaces", return_value=[("en0", "192.168.2.3", "24")])
class NetworkHealthTests(TestCase):
    def test_gateway_exception_does_not_hide_missing_local_route(self, _):
        with patch.object(routes, "snapshot", return_value=VIA) as lookup:
            health = routes.assess_health(NET, FIRST)
            lookup.assert_called_once_with(scope(VIA.target))
            self.assertEqual(health.second, VIA)
            self.assertTrue(health.inconsistent)

    def test_normal_local_and_remote(self, _):
        with patch.object(routes, "snapshot", return_value=routes.Route(
                VIA.target, VIA.address, "direct", "en0")) as lookup:
            self.assertEqual(routes.assess_health(NET, FIRST).status, "consistent")
            lookup.reset_mock()
            remote = scope("10.1.0.0/16")
            route = routes.Route(str(remote), "10.1.0.1", "tunnel", "utun1")
            self.assertEqual(routes.assess_health(remote, route).status, "remote")
            self.assertTrue(routes.assess_health(scope(VIA.target), VIA).inconsistent)
            lookup.assert_not_called()

    def test_skip_own_and_broadcast_addresses(self, interfaces):
        interfaces.return_value = [("en0", "192.168.2.2", "30")]
        net = scope("192.168.2.0/30")
        with patch.object(routes, "snapshot") as lookup:
            self.assertFalse(routes.assess_health(net, routes.Route(str(net), FIRST.address, "direct", "en0")).inconsistent)
            lookup.assert_not_called()

    def test_cancel_before_any_engine(self, _):
        app = App()
        app.screen = Mock()
        app.options = ScanOptions(route_mode="screen")
        app.inputs[0].value = str(NET)
        previous = app.devices
        with patch.object(routes, "snapshot", side_effect=[FIRST, VIA] * 4), \
                patch.object(dialogs, "choose", return_value=None) as choose, \
                patch.object(scanner, "run") as run, patch("avci.reachability.check") as ping:
            app.ping()
            app.run_plan(scanner.scan_plan(NET))
            app.run_plan(scanner.scan_plan(NET, stealth=True))
            app.run_plan(scanner.deep_plan(str(NET)))
            self.assertEqual(choose.call_count, 4)
            run.assert_not_called()
            ping.assert_not_called()
            self.assertIs(previous, app.devices)

    def test_continue_once_and_off(self, interfaces):
        app = App()
        app.screen = Mock()
        app.options = ScanOptions(route_mode="screen")
        with patch.object(routes, "snapshot", side_effect=[FIRST, VIA]), \
                patch.object(dialogs, "choose", return_value=1), \
                patch.object(scanner, "run", return_value=scanner.Result(None, "", cancelled=True)) as run:
            app.run_plan(scanner.scan_plan(NET))
            run.assert_called_once()
            health = routes.NetworkHealth.read(json.loads(run.call_args.args[0].report_health))
            self.assertTrue(health.continued)
            self.assertIsNone(health.second)
            interfaces.reset_mock()
            app.options = ScanOptions(route_mode="off")
            app.run_plan(scanner.scan_plan(NET))
            interfaces.assert_not_called()


class WarningDialogTests(TestCase):
    def test_default_cancel_escape_and_explicit_continue(self):
        app = App()
        app.screen = Mock()
        with patch.object(dialogs, "frame", return_value=Mock(w=64, height=21)), \
                patch.object(routes, "assess_health", return_value=routes.NetworkHealth("inconsistent", second=VIA)):
            for keys, expected in [(["\n"], False), (["\x1b"], False),
                                   ([dialogs.curses.KEY_DOWN, "\n"], True)]:
                app.screen.get_wch.side_effect = keys
                health = app.confirm_network_health(NET, FIRST)
                self.assertEqual(health.continued if health else False, expected)


class HealthReportTests(TestCase):
    def setUp(self):
        self.health = routes.NetworkHealth("inconsistent", True, VIA, str(NET))
        self.rows = Inventory([Device(NET[5]), Device(NET[6])], route=FIRST,
                              health=self.health, integrity=Integrity.finished(NET))

    def test_formats_and_filter(self):
        with TemporaryDirectory() as folder:
            for rows in (self.rows, select(self.rows, scope("192.168.2.20"))):
                for fmt in ("CSV", "JSON", "HTML"):
                    path = reports.save(folder, fmt, rows)
                    self.assertIn(VIA.address, path.read_text())
                    if fmt == "HTML":
                        self.assertIn("Uyarıya rağmen devam edildi", path.read_text())
                    else:
                        restored = reports.load(path)
                        self.assertEqual(restored.health, self.health)
                        self.assertEqual(restored.integrity.state, "partial")
                        self.assertEqual(len(restored), len(rows))

    def test_screen_only_hides_route_but_keeps_decision(self):
        app = App()
        app.options = ScanOptions(route_mode="screen")
        data = app.export_inventory(self.rows)
        self.assertIsNone(data.route)
        self.assertEqual(data.health, self.health.summary_only())
        self.assertEqual(self.rows.health, self.health)

    def test_dashboard_and_diff_without_device_changes(self):
        app = App()
        app.tab = 2
        app.screen = Mock()
        app.source, app.reference = Path("current.csv"), Path("previous.csv")
        app.devices = self.rows
        app.baseline = Inventory(self.rows, health=routes.NetworkHealth("consistent"))
        app.refresh()
        with patch.object(dialogs, "details") as details:
            app.dashboard()
            self.assertIn(("Devam onayı", "Uyarıya rağmen devam edildi"), details.call_args.args[2])
        canvas = Mock(w=100, height=24)
        app.draw_table(canvas)
        self.assertIn("Tutarlı →", str(canvas.put.call_args_list))
        self.assertIn("Devam onaylı", str(canvas.put.call_args_list))

    def test_old_reports_and_invalid_consent(self):
        self.assertIsNone(routes.NetworkHealth.read(None))
        for value in ({"status": "consistent", "continued": True},
                      {"status": "inconsistent", "continued": "false"}):
            with self.assertRaises(ValueError):
                routes.NetworkHealth.read(value)

    def test_summary_only_report_reopens_in_route_dialog_and_list(self):
        app = App()
        app.options = ScanOptions(route_mode="screen")
        app.screen = Mock()
        app.progress = False
        with TemporaryDirectory() as folder:
            app.open_file(reports.save(folder, "CSV", app.export_inventory(self.rows)))
        canvas = Mock(w=64, height=21)
        app.draw_table(canvas)
        self.assertIn("Devam onaylı", str(canvas.put.call_args_list))
        self.assertEqual(app.page, 4)  # One row reserved for the scan identity.
        with patch.object(dialogs, "details") as show, patch.object(routes, "snapshot") as lookup:
            app.route_details()
            lookup.assert_not_called()
            self.assertIn(("Devam onayı", "Uyarıya rağmen devam edildi"), show.call_args.args[2])
        app.draw_export(canvas)
        self.assertIn("Devam onaylı", str(canvas.put.call_args_list[-1]))

    @patch("avci.routes.local.interfaces", return_value=[(FIRST.interface, str(NET[3]), str(NET.prefixlen))])
    def test_deep_partial_status_matches_saved_csv(self, _):
        app = App()
        app.screen = Mock()
        app.progress = False
        app.options = ScanOptions(route_mode="report")
        payload = deep.DEEP_MARKER + "\n" + json.dumps({"hosts": [], "target": str(NET)})
        with TemporaryDirectory() as folder, patch("avci.integration.default_folder", return_value=Path(folder)), \
                patch.object(routes, "snapshot", side_effect=[FIRST, VIA]), \
                patch.object(dialogs, "choose", return_value=1), \
                patch.object(scanner, "run", return_value=scanner.Result(0, payload)):
            app.run_plan(scanner.deep_plan(str(NET)))
            self.assertIn("Kısmi sonuç", app.message)
            saved = reports.load(app.source)
            self.assertEqual(saved.integrity.state, "partial")
            self.assertEqual(saved.health, self.health)
            self.assertEqual(saved.route, FIRST)
            self.assertNotIn("yalnızca örnek IP", str(saved.route.details()))
