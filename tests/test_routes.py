"""Route metadata and privacy tests. No external connections."""
import curses
from ipaddress import IPv4Address
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from avci import deep, dialogs, integration, preferences, reports, routes, scanner
from avci.coverage import Inventory, PortScope
from avci.metrics import ScanMetrics
from avci.model import Device, scope, select
from avci.options import ScanOptions
from avci.tui import App


NET = scope("10.50.10.0/24")
TUNNEL = routes.Route(str(NET), "10.50.10.1", "tunnel", "utun4", interface_ip="172.16.50.12")


class RouteTests(unittest.TestCase):
    @patch("avci.local.interfaces", return_value=[("utun4", "172.16.50.12", "32")])
    def test_mac_tunnel_and_local(self, _):
        mac = "   route to: 10.50.10.1\n  interface: utun4\n      flags: <UP,HOST,DONE,STATIC>\n"
        self.assertEqual(routes.parse_route(NET, mac, True), TUNNEL)
        mac = "   route to: 127.0.0.1\ndestination: 127.0.0.1\n  interface: lo0\n      flags: <UP,HOST,DONE,LOCAL>"
        self.assertEqual(routes.parse_route(scope("127.0.0.1"), mac, True).kind, "local")
        mac = "  gateway: 192.0.2.1\n interface: en0\n flags: <UP,GATEWAY,DONE>"
        route = routes.parse_route(NET, mac, True)
        self.assertEqual((route.kind, route.gateway, route.source), ("routed", "192.0.2.1", ""))
        self.assertEqual(routes.parse_route(NET, " flags: <UP,REJECT>", True).kind, "blocked")

    def test_linux_route_types(self):
        for dev, extra, kind in (("wg0", {}, "tunnel"), ("eth0", {}, "direct"),
                                 ("eth0", {"gateway": "192.0.2.1"}, "routed")):
            output = json.dumps([dict(dev=dev, prefsrc="192.0.2.2", **extra)])
            route = routes.parse_route(NET, output, False)
            self.assertEqual((route.kind, route.interface, route.source), (kind, dev, "192.0.2.2"))
        self.assertEqual(routes.parse_route(NET, '[{"type":"prohibit"}]', False).kind, "blocked")
        for net, expected in (("192.0.2.10/31", "192.0.2.10"), ("192.0.2.5/32", "192.0.2.5")):
            self.assertEqual(routes.sample(scope(net)), expected)

    @patch("avci.routes.sys.platform", "linux")
    @patch("avci.local.ip_binary", return_value="/usr/bin/ip")
    @patch("avci.routes.subprocess.run")
    def test_local_lookup_fails_safely(self, run, _):
        run.return_value = Mock(returncode=2, stderr="RTNETLINK answers: Network is unreachable")
        self.assertEqual(routes.snapshot(NET).kind, "missing")
        self.assertEqual(run.call_args.args[0], ["/usr/bin/ip", "-j", "-4", "route", "get", "10.50.10.1"])
        run.return_value = Mock(returncode=0, stdout="[]")
        self.assertEqual(routes.snapshot(NET).kind, "unknown")
        run.side_effect = subprocess.TimeoutExpired("ip", 2)
        self.assertEqual(routes.snapshot(NET).kind, "unknown")

    @patch("avci.widgets.curses.has_colors", return_value=False)
    def test_optional_settings_and_persistence(self, _):
        screen = Mock()
        screen.getmaxyx.return_value = (21, 68)
        for count, mode in enumerate(("off", "screen", "report")):
            screen.get_wch.side_effect = [curses.KEY_UP] + [curses.KEY_RIGHT] * count + ["\x1b"]
            options = dialogs.scan_settings(screen, ScanOptions())
            self.assertEqual(options.route_mode, mode)
            with tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "settings.json"
                preferences.save(path, options)
                self.assertEqual(preferences.load(path), options)
                self.assertNotIn("utun", path.read_text())

    @patch("avci.routes.snapshot", return_value=TUNNEL)
    def test_disabled_and_preview_refresh(self, lookup):
        app = App()
        app.screen = Mock()
        app.inputs[0].value = str(NET)
        canvas = Mock(w=64, height=21)
        app.header(canvas)
        app.handle("v")
        lookup.assert_not_called()
        app.options = ScanOptions(route_mode="screen")
        app.header(canvas)
        app.header(canvas)
        self.assertEqual(lookup.call_count, 1)
        self.assertTrue(any("utun4" in call.args[2] for call in canvas.put.call_args_list))
        with patch.object(dialogs, "details") as display:
            app.handle("v")
            self.assertEqual(lookup.call_count, 2)
            self.assertIn(("Rota örneği", "10.50.10.1"), display.call_args.args[2])

    @patch("avci.routes.snapshot", return_value=TUNNEL)
    def test_remote_mask_and_arp_guard(self, _):
        app = App()
        app.options = ScanOptions(route_mode="screen")
        app.inputs[0].value = "10.50.10.15"
        self.assertFalse(app.autofill_mask())
        self.assertEqual(str(app.draft()), "10.50.10.15/32")
        app.inputs[0].value = str(NET)
        self.assertEqual(app.draft(), NET)
        with patch("avci.reachability.check") as ping, patch.object(scanner, "run") as run:
            with self.assertRaisesRegex(ValueError, "yerel"):
                app.ping()
            with self.assertRaisesRegex(ValueError, "ARP"):
                app.run_plan(scanner.scan_plan(NET, stealth=True))
            ping.assert_not_called()
            run.assert_not_called()

    @patch("avci.routes.snapshot")
    def test_missing_route_and_changed_auto_mask_keep_previous_report(self, lookup):
        app = App()
        app.options = ScanOptions(route_mode="screen")
        app.devices = Inventory(route=TUNNEL)
        with patch.object(scanner, "run") as run:
            for kind in ("missing", "blocked"):
                lookup.return_value = routes.Route(str(NET), "10.50.10.1", kind)
                with self.assertRaisesRegex(ValueError, "sistem rotası"):
                    app.run_plan(scanner.scan_plan(NET))
            app.auto_mask = True
            lookup.return_value = TUNNEL
            with self.assertRaisesRegex(ValueError, "Otomatik maske"):
                app.run_plan(scanner.scan_plan(NET))
            run.assert_not_called()
        self.assertEqual(app.devices.route, TUNNEL)

    @patch("avci.routes.snapshot")
    def test_comparison_uses_stored_data_only(self, lookup):
        app = App()
        app.options = ScanOptions(route_mode="screen")
        app.tab, app.screen, app.reference = 2, Mock(), Path("old.csv")
        app.devices = Inventory(route=TUNNEL)
        app.baseline = Inventory()
        with patch.object(dialogs, "details") as display:
            app.handle("v")
            lines = display.call_args.args[2]
            self.assertIn(("Önceki", "Kayıt yok"), lines)
            self.assertIn(("Güncel", TUNNEL.brief), lines)
        lookup.assert_not_called()

    def test_filter_export_and_redaction(self):
        devices = Inventory([Device(IPv4Address("10.50.10.3"))], PortScope("custom", "80"),
                            ScanMetrics(500), TUNNEL)
        with tempfile.TemporaryDirectory() as folder:
            for chosen in (NET, scope("192.0.2.1")):
                rows = select(devices, chosen)
                for mode in ("report", "screen", "off"):
                    app = App()
                    app.options = ScanOptions(route_mode=mode)
                    export = app.export_inventory(rows)
                    for fmt in ("CSV", "JSON", "HTML"):
                        path = reports.save(folder, fmt, export)
                        self.assertEqual("utun4" in path.read_text(), mode == "report")
                        self.assertEqual("172.16.50.12" in path.read_text(), mode == "report")
                        if fmt != "HTML":
                            loaded = reports.load(path)
                            self.assertEqual(loaded.route, TUNNEL if mode == "report" else None)
                            self.assertEqual(loaded.metrics, devices.metrics)
                            self.assertEqual(loaded.port_scope, devices.port_scope)
                self.assertEqual(rows.route, TUNNEL)

    def test_invalid_route_rejected(self):
        for data in (dict(interface="<script>"), dict(gateway="invalid"), dict(kind=[]),
                     dict(address="192.0.2.10"), dict(target="10.50.10.1/24")):
            with self.assertRaises(ValueError):
                routes.Route.read(dict(TUNNEL.record(), **data))

    @patch("avci.routes.snapshot", return_value=TUNNEL)
    @patch("avci.local.interfaces", return_value=[(TUNNEL.interface, TUNNEL.interface_ip, "32")])
    def test_snapshot_at_run_time_and_no_lookup_on_reopen(self, _, lookup):
        for mode in ("screen", "report", "off"):
            with tempfile.TemporaryDirectory() as folder, patch.object(integration, "default_folder", return_value=Path(folder)):
                app = App()
                app.screen = Mock()
                app.progress = False
                app.options = ScanOptions(route_mode=mode)
                result = scanner.Result(0, deep.DEEP_MARKER + '\n' + json.dumps({"hosts": [], "target": str(NET)}))
                with patch.object(scanner, "run", return_value=result):
                    app.run_plan(scanner.deep_plan(str(NET)))
                self.assertEqual(app.rows.route, None if mode == "off" else TUNNEL)
                self.assertEqual(reports.load(app.source).route, TUNNEL if mode == "report" else None)
                app.open_file(app.source)
                with patch.object(dialogs, "details"):
                    app.handle("v")
                with patch.object(scanner, "run", return_value=scanner.Result(None, "", cancelled=True)) as run:
                    app.run_plan(scanner.scan_plan(NET))
                    meta = run.call_args.args[0].report_route
                    self.assertEqual(json.loads(meta) if meta else None, TUNNEL.record() if mode == "report" else None)
        self.assertEqual(lookup.call_count, 4)


if __name__ == "__main__":
    unittest.main()
