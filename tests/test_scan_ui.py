from ipaddress import IPv4Address as IP
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from avci import deep, reports, scanner
from avci.model import Device, scope
from avci.options import ScanOptions
from avci.tui import App
from avci.widgets import Editor


class ScanControlTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.app = App()
        self.app.screen = Mock()

    def press(self, key):
        try:
            return self.app.handle(key)
        except (OSError, ValueError, RuntimeError) as exc:
            self.app.notice(exc, True)
            return True

    def enter_scope(self, address, mask=""):
        self.app.tab = 0
        self.app.inputs = [Editor(address, 32), Editor(mask, 15)]

    def test_actions_expose_scan_stealth_and_deep(self):
        actions = {key: label for key, label, _ in self.app.actions()}
        self.assertEqual(set("tzx"), set(actions) & set("tzx"))
        self.assertIn("Düşük Trafik Modu", actions["z"])
        self.assertIn("Kapalı", actions["z"])
        self.app.handle("z")
        self.assertTrue(self.app.stealth)
        self.assertIn("Düşük Trafik Modu açık", self.app.message)
        actions = {key: label for key, label, _ in self.app.actions()}
        self.assertIn("Açık", actions["z"])
        self.app.handle("z")
        self.assertFalse(self.app.stealth)

    def test_scan_button_builds_stealth_plan(self):
        self.enter_scope("192.0.2.0", "24")
        self.app.stealth = True
        with patch.object(self.app, "run_plan") as run:
            self.app.handle("t")
        plan = run.call_args.args[0]
        self.assertEqual(plan.target, "192.0.2.0/24")
        self.assertEqual(plan.args[:3], ("192.0.2.0/24", "--save", "--stealth"))
        self.assertIn("--warm-arp", plan.args)
        self.assertTrue(plan.stealth)

    def test_scan_button_builds_normal_plan(self):
        self.enter_scope("192.0.2.0", "24")
        with patch.object(self.app, "run_plan") as run:
            self.app.handle("t")
        plan = run.call_args.args[0]
        self.assertEqual(plan.args[:2], ("192.0.2.0/24", "--save"))
        self.assertIn("--engine", plan.args)
        self.assertFalse(run.call_args.args[0].stealth)

    def test_default_scan_requires_target(self):
        self.app.tab = 0
        with patch.object(self.app, "run_plan") as run:
            handled = self.press("t")
        self.assertTrue(handled)
        self.assertTrue(self.app.error)
        self.assertIn("IP adresi veya CIDR", self.app.message)
        run.assert_not_called()

    def test_deep_scan_uses_selected_finding(self):
        self.app.tab = 1
        self.app.rows = [Device(IP("192.0.2.15"), ports=(443,))]
        with patch("avci.tui.scanner.needs_password", return_value=False), \
             patch.object(self.app, "run_plan") as run:
            self.app.handle("x")
        plan = run.call_args.args[0]
        self.assertTrue(plan.deep)
        self.assertEqual(plan.args, ("--deep", "192.0.2.15", "--engine", "auto",
                                     "--port-mode", "default", "--rate", "3000",
                                     "--naabu-timeout", "300", "--naabu-retries", "1",
                                     "--rustscan-timeout", "60", "--rustscan-ulimit", "2000",
                                     "--rustscan-scan-order", "serial", "--nmap-timing", "4",
                                     "--nmap-min-rate", "500", "--httpx-timeout", "3",
                                     "--httpx-threads", "50", "--deep-json"))
        self.assertIsNone(plan.password)

    def test_deep_scan_asks_for_password_and_passes_it(self):
        self.enter_scope("192.0.2.15")
        with patch("avci.tui.scanner.needs_password", return_value=True), \
             patch("avci.tui.dialogs.password", return_value="s3cret") as password, \
             patch.object(self.app, "run_plan") as run:
            self.press("x")
        self.assertIn("192.0.2.15", password.call_args.args[2])
        plan = run.call_args.args[0]
        self.assertEqual(plan.password, "s3cret")
        self.assertEqual(plan.target, "192.0.2.15")

    def test_deep_scan_password_cancel_keeps_state(self):
        self.enter_scope("192.0.2.15")
        with patch("avci.tui.scanner.needs_password", return_value=True), \
             patch("avci.tui.dialogs.password", return_value=None), \
             patch.object(self.app, "run_plan") as run:
            self.press("x")
        run.assert_not_called()
        self.assertIn("iptal edildi", self.app.message)

    def test_deep_scan_accepts_cidr_subnet(self):
        self.enter_scope("192.0.2.0", "24")
        with patch("avci.tui.scanner.needs_password", return_value=False), \
             patch.object(self.app, "run_plan") as run:
            self.press("x")
        plan = run.call_args.args[0]
        self.assertTrue(plan.deep)
        self.assertEqual(plan.target, "192.0.2.0/24")
        self.assertEqual(plan.args, ("--deep", "192.0.2.0/24", "--engine", "auto",
                                     "--port-mode", "default", "--rate", "3000",
                                     "--naabu-timeout", "300", "--naabu-retries", "1",
                                     "--rustscan-timeout", "60", "--rustscan-ulimit", "2000",
                                     "--rustscan-scan-order", "serial", "--nmap-timing", "4",
                                     "--nmap-min-rate", "500", "--httpx-timeout", "3",
                                     "--httpx-threads", "50", "--deep-json"))

    def test_main_menu_keyboard_filter_and_clear(self):
        self.enter_scope("192.0.2.15", "24")
        self.app.source = Path("/tmp/ornek-rapor.csv")
        self.app.devices = [Device(IP("192.0.2.15"))]
        self.app.handle("\x06")
        self.assertEqual(self.app.network, scope("192.0.2.0/24"))
        self.assertEqual(self.app.tab, 1)
        self.assertIn("Kapsam", self.app.message)
        self.app.tab = 0
        self.app.handle("\x0c")
        self.assertEqual((self.app.inputs[0].value, self.app.inputs[1].value), ("", ""))
        self.assertIn("IP filtresi kaldırıldı", self.app.message)

    def test_settings_shortcut_applies_selected_engine(self):
        with patch("avci.tui.dialogs.scan_settings",
                   return_value=ScanOptions(engine="rustscan")) as picker:
            self.app.handle("a")
        picker.assert_called_once()
        self.assertEqual(self.app.options.engine, "rustscan")
        self.assertIn("Motor: rustscan", self.app.message)


class RunPlanTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.app = App()
        self.app.screen = Mock()
        self.app.screen.getmaxyx.return_value = (24, 80)

    def test_successful_scan_opens_saved_report(self):
        path = self.folder / "host-avcisi-betik-test.csv"
        path.write_text("IP\n")
        plan = scanner.scan_plan(scope("192.0.2.0/24"), stealth=True)
        with patch("avci.tui.scanner.run",
                   return_value=scanner.Result(0, "CSV saved (Excel-ready): " + str(path))), \
             patch("avci.tui.scanner.saved_report", return_value=path), \
             patch.object(self.app, "open_file") as open_file:
            self.app.run_plan(plan)
        open_file.assert_called_once_with(path)
        self.assertFalse(self.app.error)
        self.assertIn("Düşük Trafik Modu tamamlandı", self.app.message)

    def test_cancel_does_not_replace_results(self):
        plan = scanner.scan_plan(scope("192.0.2.0/24"))
        with patch("avci.tui.scanner.run", return_value=scanner.Result(None, "", cancelled=True)), \
             patch.object(self.app, "open_file") as open_file:
            self.app.run_plan(plan)
        open_file.assert_not_called()
        self.assertIn("iptal edildi", self.app.message)

    def test_failure_shows_details_and_keeps_results(self):
        plan = scanner.scan_plan(scope("192.0.2.0/24"))
        with patch("avci.tui.scanner.run", return_value=scanner.Result(1, "engine failed")), \
             patch("avci.tui.dialogs.details") as details, \
             patch.object(self.app, "open_file") as open_file:
            self.app.run_plan(plan)
        open_file.assert_not_called()
        details.assert_called_once()
        self.assertTrue(self.app.error)
        self.assertIn("başarısız", self.app.message)

    def test_missing_saved_path_is_an_error(self):
        plan = scanner.scan_plan(scope("192.0.2.0/24"))
        with patch("avci.tui.scanner.run", return_value=scanner.Result(0, "done")), \
             patch("avci.tui.scanner.saved_report", return_value=None), \
             patch("avci.tui.dialogs.details"), \
             patch.object(self.app, "open_file") as open_file:
            self.app.run_plan(plan)
        open_file.assert_not_called()
        self.assertTrue(self.app.error)
        self.assertIn("doğrulanamadı", self.app.message)

    def test_deep_success_populates_findings_list(self):
        plan = scanner.deep_plan("192.0.2.15")
        report = {
            "target": "192.0.2.15",
            "tcp_scope": {"mode": "custom", "ports": "22,80,443"},
            "hosts": [{
                "ip": "192.0.2.15", "hostname": "sunucu", "mac": "02:00:00:00:00:15",
                "vendor": "Ornek", "scripts": {},
                "ports": [
                    {"port": 22, "protocol": "tcp", "service": "ssh", "product": "OpenSSH",
                     "version": "9.6", "extrainfo": "", "tunnel": "", "scripts": {"banner": "demo"}},
                    {"port": 443, "protocol": "tcp", "service": "https", "product": "",
                     "version": "", "extrainfo": "", "tunnel": "ssl", "scripts": {}},
                ],
            }],
        }
        output = deep.DEEP_MARKER + "\n" + json.dumps(report)
        with patch("avci.tui.scanner.run", return_value=scanner.Result(0, output)), \
             patch("avci.tui.integration.default_folder", return_value=self.folder):
            self.app.run_plan(plan)
        self.assertEqual(self.app.deep_target, "192.0.2.15")
        self.assertEqual(self.app.tab, 1)
        self.assertEqual([str(row.ip) for row in self.app.rows], ["192.0.2.15"])
        self.assertEqual(self.app.rows[0].ports, (22, 443))
        self.assertEqual(self.app.rows[0].labels, "🔐 SSH, 🌐 WEB")
        self.assertEqual(self.app.rows[0].vendor, "Ornek")
        self.assertIn("Derin tarama tamamlandı", self.app.message)
        self.assertEqual(self.app.source_name, "Derin tarama · 192.0.2.15")
        saved = list(self.folder.glob("host-avcisi-betik-*.csv"))
        self.assertEqual(len(saved), 1)
        self.assertEqual(self.app.source, saved[0])
        loaded = reports.load(saved[0])
        self.assertEqual(loaded.deep_settings, plan.deep_settings)
        self.assertEqual(loaded.integrity.target, scope(plan.target))
        self.assertEqual(loaded.integrity.state, "completed")
        self.assertEqual(loaded.port_scope.record(), report["tcp_scope"])
        self.assertEqual(loaded[0].labels, "🔐 SSH, 🌐 WEB")
        self.assertEqual(loaded[0].tech, "OpenSSH")
        reopened = App(saved[0])
        self.assertEqual(reopened.deep_hosts["192.0.2.15"], report["hosts"][0])
        reopened.screen = Mock()
        with patch("avci.tui.dialogs.sections") as show:
            reopened.detail()
        self.assertIn("OpenSSH 9.6", str(show.call_args))
        self.assertIn("demo", str(show.call_args))

    def test_autosave_failure_keeps_results_and_warns(self):
        plan = scanner.deep_plan("192.0.2.15")
        host = dict(ip=plan.target, hostname="demo", ports=[], scripts={})
        output = deep.DEEP_MARKER + "\n" + json.dumps({"hosts": [host]})
        with patch("avci.tui.scanner.run", return_value=scanner.Result(0, output)), \
             patch("avci.tui.reports.save", side_effect=OSError("disk dolu")):
            self.app.run_plan(plan)
        self.assertTrue(self.app.error)
        self.assertIn("F4", self.app.message)
        self.assertIn("disk dolu", self.app.message)
        self.assertIsNone(self.app.source)
        self.assertEqual(self.app.rows[0].deep_host, host)


if __name__ == "__main__":
    unittest.main()
