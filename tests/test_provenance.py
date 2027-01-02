"""Offline checks for report provenance and legacy imports."""
from dataclasses import asdict, replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch
import json
import os

from avci import dialogs, provenance, reports, scanner
from avci.coverage import Inventory, PortScope
from avci.model import Device, scope, select
from avci.options import ScanOptions
from avci.tui import App

NET = scope("192.0.2.0/24")


class ProvenanceTests(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.options = ScanOptions(engine="auto", workspace="Test", httpx_threads="45", os_detect=True)
        self.info = replace(provenance.ping_info(NET, self.options, True, False), mode="deep",
                            attempts=("naabu", "rustscan"), stages=("naabu", "rustscan", "nmap"),
                            effective={"httpx_threads": "2", "intel": True}, versions={"nmap": "7.94"})
        self.rows = Inventory([Device(NET[1]), Device(NET[2])], scan_info=self.info)

    def test_formats_identity_and_empty_filtered_export(self):
        for rows in (self.rows, select(self.rows, scope("192.0.2.33"))):
            for fmt in ("CSV", "JSON", "HTML"):
                path = reports.save(self.folder, fmt, rows)
                self.assertIn(self.info.run_id, path.read_text())
                if fmt == "HTML":
                    self.assertIn("naabu → rustscan", path.read_text())
                    self.assertIn("7.94", path.read_text())
                else:
                    loaded = reports.load(path)
                    self.assertEqual(loaded.scan_info, self.info)
                    self.assertEqual(loaded.scan_info.actual, "rustscan")
                    self.assertEqual(len(loaded), len(rows))

    def test_real_attempts_and_allowlist(self):
        options = dict(asdict(self.options), password="never-write", notifications=False, progress=True)
        fields = ["engine","auto","effective","1","started",self.info.started,"privilege","sudo",
                  "ui", json.dumps(options),"mode","deep","attempt","naabu","attempt","rustscan",
                  "stage","nmap","stage","httpx","httpx_threads","2"]
        path = self.folder / "scan.info"
        path.write_bytes(("\0".join(fields)+"\0").encode())
        with patch.dict(os.environ, HOST_AVCISI_RUN_FILE=str(path)), \
                patch.object(provenance, "_brew_version", return_value=None):
            info = provenance.read_run(str(NET))
        self.assertTrue(info.fallback)
        self.assertEqual(info.actual, "rustscan")
        self.assertEqual(info.settings, self.info.settings)
        self.assertEqual(info.effective, self.info.effective)
        self.assertNotIn("never-write", json.dumps(info.record()))
        self.assertFalse(replace(info, attempts=("naabu",)).fallback)

    def test_legacy_never_uses_current_settings(self):
        old = Inventory(port_scope=PortScope("custom", "80,443"))
        path = reports.save(self.folder, "CSV", old)
        app = App(path)
        app.options = self.options
        data = dict(provenance.details(app.devices))
        self.assertEqual(data["Seçilen motor"], "Bilinmiyor")
        self.assertEqual(data["Çalışan motor"], "Bilinmiyor")
        self.assertEqual(data["Portlar"], "80,443")
        self.assertEqual(data["HTTPX thread"], "Bilinmiyor")
        self.assertIsNone(reports.load(reports.save(self.folder, "JSON", app.rows)).scan_info)

    def test_diff_excludes_run_id_and_time_but_compares_settings(self):
        other = replace(self.info, run_id="other", started="2026-01-01T00:00:00Z")
        prior = Inventory(scan_info=other)
        self.assertFalse(provenance.differences(prior, self.rows))
        prior.scan_info = replace(other, settings=dict(other.settings, httpx_threads="10"))
        app = App()
        app.screen = Mock()
        app.tab = 2
        app.baseline, app.devices = prior, self.rows
        app.source, app.reference = Path("new.csv"), Path("old.csv")
        with patch.object(dialogs, "details") as show:
            app.handle("h")
        self.assertIn("10 → 45", str(show.call_args))
        self.assertIn(self.info.run_id, str(show.call_args))

    def test_ping_and_invalid_import(self):
        ping = provenance.ping_info(NET, self.options, False, False)
        self.assertEqual(ping.actual, "ping")
        self.assertEqual(ping.selected, "ping")
        with self.assertRaises(ValueError):
            provenance.ScanInfo.read(dict(ping.record(), attempts=["bogus"]))

    def test_no_sudo_password_in_engine_environment(self):
        plan = scanner.deep_plan(str(NET), "never-write", self.options)
        with patch("avci.scanner.subprocess.Popen", side_effect=OSError) as popen:
            with self.assertRaises(OSError):
                scanner.run(plan)
        options = popen.call_args.kwargs["env"]["HOST_AVCISI_REPORT_OPTIONS"]
        self.assertNotIn("never-write", options)
        self.assertTrue(set(asdict(self.options)).issubset(json.loads(options)))
