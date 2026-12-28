import csv
from ipaddress import IPv4Address
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from avci import details, integration, reachability, reports, roles, services
from avci.model import Device, compare
from avci.tui import App

IP = IPv4Address("192.0.2.20")


class RegistryTests(unittest.TestCase):
    def test_all_system_ports_are_accounted_for(self):
        data = json.loads((integration.ROOT / 'avci/iana_tcp.json').read_text())['tcp']
        self.assertEqual(set(map(int, data)), set(range(1, 1024)))
        for number, entry in data.items():
            with self.subTest(port=number):
                self.assertIn(int(number), services.TCP_HINTS)
                self.assertNotEqual(details.service_for(int(number)), "Bilinmeyen servis")
                if isinstance(entry, str):
                    self.assertEqual(services.TCP_HINTS[int(number)], services.REGISTRY_STATES[entry])
        self.assertIn("name / nameserver", services.hint(42))
        self.assertIn("TCP kaydı yok", services.hint(716))
        self.assertNotIn("pana", services.hint(716))
        self.assertIn("Kayıt kaldırılmış", services.hint(585))
        self.assertIn("Ayrılmış", services.hint(2))
        self.assertIn("Atanmamış", services.hint(4))


class DeviceRoleTests(unittest.TestCase):
    def test_ambiguous_and_unassigned_ports_do_not_identify_a_device(self):
        for port in (2, 4, 716, 9100, 65535):
            self.assertEqual(list(roles.classify(Device(IP, ports=(port,)))), [roles.UNKNOWN])

    def test_reported_service_overrides_port_and_avoids_udp_inference(self):
        host = {"ip": str(IP), "ports": [
            {"port": 88, "product": "PostgreSQL", "protocol": "tcp"},
            {"port": 443, "protocol": "udp"},
            {"port": 9100, "service": "node-exporter"}]}
        device = Device(IP, ports=(88, 443, 9100), deep_host=host)
        self.assertEqual(roles.classify(device), {"🗄️ Veritabanı": "88/tcp · postgresql",
                                                  "📊 İzleme ve günlükler": "9100/tcp · node-exporter"})

    def test_roles_round_trip_without_changing_labels_or_diffs(self):
        device = Device(IP, ports=(53, 88, 389, 636), labels="Özgün")
        rows = [device, Device(IP + 1, ports=(53,))]
        totals = dict(roles.totals(rows))
        self.assertEqual(totals, {"🌍 DNS": 2, "🎫 Kimlik doğrulama": 1, "📇 Dizin hizmetleri": 1})
        with TemporaryDirectory() as folder:
            path = reports.save(folder, "CSV", rows)
            with path.open(encoding="utf-8-sig", newline="") as stream:
                next(stream)
                row = next(csv.DictReader(stream, delimiter=";"))
                self.assertIn("📇 Dizin hizmetleri", row["POSSIBLE_ROLES"])
                self.assertEqual(row["LABELS"], "Özgün")
            js = reports.save(folder, "JSON", rows)
            data = json.loads(js.read_text())
            self.assertIn("88/tcp", data["devices"][0]["possible_roles"]["🎫 Kimlik doğrulama"])
            self.assertEqual(compare(reports.load(path), reports.load(js)), [])
            html = reports.save(folder, "HTML", rows).read_text()
            self.assertIn("🌍 DNS <b>2 cihaz", html)
            self.assertIn("88/tcp (tahmin)", html)
            app = App(path)
            app.screen = None
            with patch("avci.tui.dialogs.details") as dialog:
                app.dashboard()
            self.assertIn(("2 cihaz", "🌍 DNS"), dialog.call_args.args[2])

    def test_ping_is_not_classified(self):
        with TemporaryDirectory() as folder:
            rows = [Device(IP, labels=reachability.REPLIED)]
            self.assertNotIn("POSSIBLE_ROLES", reports.save(folder, "CSV", rows).read_text())
            self.assertNotIn("possible_roles", reports.save(folder, "JSON", rows).read_text())
            self.assertNotIn("Olası cihaz rolleri", reports.save(folder, "HTML", rows).read_text())
