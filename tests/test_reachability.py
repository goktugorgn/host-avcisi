"""Exercise the reachability path with synthetic interfaces and no network traffic."""
from ipaddress import IPv4Address
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from avci import integration, reachability as ping, reports
from avci.model import Device, scope
from avci.tui import App


class ReachabilityTests(unittest.TestCase):
    def setUp(self):
        links = patch("avci.reachability.local.interfaces",
                      return_value=[("test0", "10.0.1.7", "24")])
        self.links = links.start()
        self.addCleanup(links.stop)

    def test_single_and_cidr(self):
        self.assertEqual(ping.plan(scope("10.0.1.4")), ("test0", [IPv4Address("10.0.1.4")]))
        self.assertEqual([str(ip) for ip in ping.plan(scope("10.0.1.9/30"))[1]],
                         ["10.0.1.9", "10.0.1.10"])
        self.assertEqual(len(ping.plan(scope("10.0.1.0/24"))[1]), 254)
        self.assertEqual(len(ping.plan(scope("10.0.1.4/31"))[1]), 2)
        self.assertEqual(len(ping.plan(scope("10.0.1.0/31"))[1]), 1)

    def test_reject_before_ping(self):
        with patch.object(ping, "_ping") as call:
            for address in ("", "10.0.1.0", "10.0.1.255", "10.0.2.2", "10.0.0.0/23", "192.0.2.7"):
                with self.subTest(address=address), self.assertRaises(ValueError):
                    ping.check(scope(address), Mock())
            self.links.return_value = []
            with self.assertRaises(ValueError):
                ping.check(scope("10.0.1.4"), Mock())
            call.assert_not_called()

    def test_exit_codes(self):
        host = IPv4Address("10.0.1.4")
        for platform, unanswered in (("darwin", 2), ("linux", 1)):
            with patch.object(ping.sys, "platform", platform), patch.object(subprocess, "run") as run:
                for code, status in ((0, ping.REPLIED), (unanswered, ping.SILENT), (64, ping.FAILED)):
                    run.return_value.returncode = code
                    run.return_value.stdout = b""
                    self.assertEqual(ping._ping("/bin/ping", "test0", host)[0].labels, status)
                    self.assertIn("test0", run.call_args.args[0])
                run.side_effect = subprocess.TimeoutExpired("ping", 2)
                self.assertEqual(ping._ping("/bin/ping", "test0", host)[0].labels, ping.FAILED)

    def test_progress_and_cancel(self):
        with patch.object(Path, "is_file", return_value=True), patch.object(ping, "_ping") as call:
            call.side_effect = lambda binary, interface, ip: (Device(ip, labels=ping.REPLIED), None)
            result = ping.check(scope("10.0.1.0/24"), lambda dev, count, rows: not rows)
            self.assertIsNone(result)
            self.assertLessEqual(call.call_count, 4)

    def test_cancellation_preserves_existing_results(self):
        app = App()
        app.screen = Mock()
        app.source = Path("before.csv")
        app.devices = [Device(IPv4Address("10.0.1.15"))]
        app.refresh()
        with patch.object(ping, "check", return_value=None):
            app.handle("p")
        self.assertEqual(app.source.name, "before.csv")
        self.assertEqual(app.rows, app.devices)
        app.screen.timeout.assert_called_with(-1)

    def test_results_and_exports(self):
        with patch.object(Path, "is_file", return_value=True), patch.object(ping, "_ping") as call:
            call.side_effect = lambda binary, interface, ip: (Device(
                ip, labels=ping.REPLIED if str(ip).endswith(".1") else ping.SILENT), 56)
            rows = ping.check(scope("10.0.1.0/30"), lambda *args: True)
        self.assertEqual(call.call_count, 2)
        self.assertEqual(ping.counts(rows), (1, 1, 0))
        with TemporaryDirectory() as folder:
            csv_file = integration.export_csv(Path(folder), rows)
            json_file = reports.save(folder, "JSON", rows)
            for path in (csv_file, json_file):
                self.assertEqual(reports.load(path), rows)
                self.assertTrue(App(path).ping_report)
