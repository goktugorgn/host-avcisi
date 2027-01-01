"""Regression checks using only saved observations."""
import csv
from dataclasses import replace
from ipaddress import IPv4Address
import json
import tempfile
import unittest
from unittest.mock import patch

from avci import reports, roles
from avci.model import Device, compare
from avci.tui import App, _display_change
from avci.web import WebService


class ObservationTests(unittest.TestCase):
    def setUp(self):
        self.ip = IPv4Address("192.0.2.5")
        self.web = WebService("https://192.0.2.5/test", 443, 200, tech="Grafana")
        self.host = {"ip": str(self.ip), "ports": [{"port": 443, "service": "https"}]}
        self.device = Device(self.ip, ports=(443,), web_services=(self.web,), deep_host=self.host)

    def test_technology_complements_deep_service(self):
        for device in (self.device, replace(self.device, deep_host=None)):
            result = roles.classify(device)
            self.assertIn("🌐 Web", result)
            self.assertIn("HTTPX", result["📊 İzleme ve günlükler"])
        legacy = replace(self.device, web_services=(), tech="Grafana")
        self.assertIn("📊 İzleme ve günlükler", roles.classify(legacy))

    def test_http_changes_in_table_and_details(self):
        other = replace(self.web, url=self.web.url + "/help", status_code=404)
        old = replace(self.device, web_services=(self.web, other))
        new = replace(old, web_services=(other, replace(self.web, status_code=403)))
        with tempfile.TemporaryDirectory() as folder:
            before = reports.load(reports.save(folder, "CSV", [old]))
            after = reports.load(reports.save(folder, "JSON", [new]))
        change, = compare(before, after)
        self.assertEqual(change.http_changes, ((443, self.web.url, "200", "403"),))
        self.assertIn("200 → 403", _display_change(change, False))
        app = App()
        app.tab, app.changes, app.screen = 2, [change], None
        with patch("avci.tui.dialogs.details") as show:
            app.detail()
        self.assertIn(("HTTP 443", "200  →  403  ·  " + self.web.url), show.call_args.args[2])

    def test_unobserved_and_reordered_http_data(self):
        other = replace(self.web, status_code=403)
        for services in ((), (replace(other, status_code=None),), (replace(other, port=8443),),
                         (replace(other, url=self.web.url + "2"),)):
            self.assertEqual(compare([self.device], [replace(self.device, web_services=services)]), [])
        old = replace(self.device, web_services=(other, self.web))
        new = replace(old, web_services=(self.web, other, self.web))
        self.assertEqual(compare([old], [new]), [])

    def test_os_summary_and_all_candidates_survive_export(self):
        guesses = [{"name": "Alternative", "accuracy": 30},
                   {"name": "Example OS", "accuracy": 95, "vendor": "Example Vendor",
                    "type": "general purpose", "osgen": "5.X", "family": "Linux"}]
        device = replace(self.device, deep_host=dict(self.host, os=guesses))
        with tempfile.TemporaryDirectory() as folder:
            path = reports.save(folder, "CSV", [device])
            with path.open(encoding="utf-8-sig", newline="") as stream:
                next(stream)
                row = next(csv.DictReader(stream, delimiter=";"))
            self.assertEqual([row[key] for key in reports.OS_FIELDS],
                             ["Example OS", "95", "Linux", "Example Vendor", "general purpose", "5.X"])
            loaded = reports.load(path)
            exported = reports.save(folder, "JSON", loaded)
            self.assertEqual(json.loads(exported.read_text())["devices"][0]["deep_host"]["os"], guesses)
            html = reports.save(folder, "HTML", reports.load(exported)).read_text()
            for text in ("Example OS", "Alternative", "Linux", "Example Vendor", "general purpose", "5.X", "%95"):
                self.assertIn(text, html)
