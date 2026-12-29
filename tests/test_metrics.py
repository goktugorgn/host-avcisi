"""Run-wide measurements, with no network access or wall-clock assumptions."""
from ipaddress import IPv4Address
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from avci import integration, reachability, reports
from avci.coverage import Inventory, PortScope
from avci.metrics import ScanMetrics, nmap_sent
from avci.model import Device, scope, select
from avci.tui import App


class MetricTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.devices = [Device(IPv4Address("192.0.2.1")), Device(IPv4Address("192.0.2.2"))]

    def test_only_count_reported_raw_sends(self):
        lines = [
            "    Raw packets sent: 2 (80B) | Rcvd: 3 (120B)",
            "Raw packets sent: 1000 (44.008KB) | Rcvd: 30 (1.230KB)",
            "Raw packets sent: 5 (200B) | Rcvd: 0 (0B) trailing junk",
            "Raw packets sent: -1 (40B) | Rcvd: 0 (0B)",
        ]
        self.assertEqual(nmap_sent(lines), dict(nmap_raw_sent_packets=1002, nmap_raw_sent_bytes=44088))
        self.assertEqual(nmap_sent(["Raw packets sent: 0 (0B) | Rcvd: 1 (40B)"]), {})
        lines.append("Raw packets sent: 25000 (1.100MB) | Rcvd: 4 (160B)")
        self.assertEqual(nmap_sent(lines), dict(nmap_raw_sent_packets=26002, nmap_raw_sent_bytes=None))

    def test_raw_counters_survive_filtered_exports_without_becoming_total(self):
        metrics = ScanMetrics(2500, nmap_raw_sent_packets=20, nmap_raw_sent_bytes=880)
        rows = select(Inventory(self.devices, metrics=metrics), scope("192.0.2.1"))
        for fmt in ("CSV", "JSON"):
            saved = reports.load(reports.save(self.folder, fmt, rows))
            self.assertEqual(saved.metrics, metrics)
            self.assertIsNone(saved.metrics.traffic_bytes)
        html = reports.save(self.folder, "HTML", rows).read_text()
        self.assertIn("Nmap ham çıkış", html)
        self.assertIn("880 bayt · 20 paket (kısmi)", html)
        self.assertNotIn("Toplam trafik 880", html)
        with self.assertRaises(ValueError):
            ScanMetrics.read(dict(duration_ms=1, nmap_raw_sent_bytes=70))

    def test_earlier_csv_with_only_duration_and_ping(self):
        path = self.folder / "earlier.csv"
        path.write_text("IP,SCAN_DURATION_MS,SCAN_TRAFFIC_BYTES,PING_PAYLOAD_SENT_BYTES\n"
                        "192.0.2.1,300,Ölçülemedi,56\n")
        self.assertEqual(reports.load(path).metrics, ScanMetrics(300, ping_payload_sent_bytes=56))

    def test_elapsed_is_monotonic_and_displays_hours(self):
        with patch("avci.metrics.clock_ns", return_value=3_723_456_999_999):
            metrics = ScanMetrics.elapsed(0)
        self.assertEqual(metrics.duration_ms, 3723456)
        self.assertIn("01:02:03,456", metrics.summary())
        self.assertIn("Ölçülemedi", metrics.summary())

    def test_filter_export_and_reopen_preserve_run_wide_metrics(self):
        for traffic in (None, 0, 54321):
            metrics = ScanMetrics(1234, traffic)
            source = Inventory(self.devices, PortScope("custom", "22,80"), metrics)
            for target in ("192.0.2.1", "192.0.2.3"):
                rows = select(source, scope(target))
                csv = integration.export_csv(self.folder, rows)
                js = reports.save(self.folder, "JSON", rows)
                html = reports.save(self.folder, "HTML", rows).read_text()
                for path in (csv, js):
                    loaded = reports.load(path)
                    self.assertEqual(loaded, rows)
                    self.assertEqual(loaded.metrics, metrics)
                    self.assertEqual(loaded.port_scope, source.port_scope)
                self.assertEqual(json.loads(js.read_text())["scan_metrics"]["traffic_bytes"], traffic)
                self.assertIn("Tüm tarama", html)
                self.assertIn("Ölçülemedi" if traffic is None else f"{traffic} bayt", html)

    def test_legacy_files_keep_unknown_metrics(self):
        for fmt in ("CSV", "JSON"):
            old = reports.save(self.folder, fmt, self.devices)
            self.assertIsNone(reports.load(old).metrics)

    def test_bad_measurements_do_not_replace_active_report(self):
        path = reports.save(self.folder, "CSV", Inventory(self.devices, metrics=ScanMetrics(4711)))
        app = App(path)
        path.write_bytes(path.read_bytes().replace(b"4711", b"4712", 1))
        with self.assertRaisesRegex(ValueError, "farklı tarama"):
            app.open_file(path)
        self.assertEqual(app.rows.metrics.duration_ms, 4711)
        for value in (-1, 1.5, True, "0", 2**64):
            with self.assertRaises(ValueError):
                ScanMetrics.read({"duration_ms": 100, "traffic_bytes": value})

    def test_dashboard_and_export_screen(self):
        path = reports.save(self.folder, "CSV", Inventory(self.devices, metrics=ScanMetrics(1250)))
        app = App(path)
        app.screen = Mock()
        with patch("avci.tui.dialogs.details") as details:
            app.dashboard()
            rows = details.call_args.args[2]
            self.assertIn(("Tarama süresi", "00:00:01,250"), rows)
            self.assertIn(("Toplam trafik", "Ölçülemedi"), rows)
        canvas = Mock()
        app.draw_export(canvas)
        self.assertTrue(any("00:00:01,250" in call.args[2] for call in canvas.put.call_args_list))

    def test_ping_requires_explicit_payload_and_send_confirmation(self):
        examples = (
            (b"PING 192.0.2.1 (192.0.2.1): 56 data bytes\n1 packets transmitted, 0 received", 56),
            (b"PING 192.0.2.1 (192.0.2.1) 48(76) bytes of data.\n1 packet transmitted, 1 received", 48),
        )
        for output, expected in examples:
            self.assertEqual(reachability._sent_payload(output), expected)
            self.assertIsNone(reachability._sent_payload(output.splitlines()[0]))
            self.assertIsNone(reachability._sent_payload(output.replace(b"1 packet", b"0 packet")))

    def test_partial_ping_result_never_becomes_total(self):
        for last, expected in ((56, 112), (None, None)):
            with patch.object(reachability, "plan", return_value=("test", [d.ip for d in self.devices])), \
                 patch.object(Path, "is_file", return_value=True), \
                 patch.object(reachability, "_ping", side_effect=[(self.devices[0], 56), (self.devices[1], last)]):
                rows = reachability.check(scope("192.0.2.0/30"), lambda *args: True)
            self.assertIsNone(rows.metrics.traffic_bytes)
            self.assertEqual(rows.metrics.ping_payload_sent_bytes, expected)
            self.assertEqual(reports.load(integration.export_csv(self.folder, rows)).metrics, rows.metrics)
