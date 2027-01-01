import csv
from ipaddress import IPv4Address as IP
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from avci import integration, local, reports
from avci.model import Device, address_range, compare, parse_ports, scope, select
from avci.tui import App


class ScopeTests(unittest.TestCase):
    def test_forms(self):
        self.assertIsNone(scope(""))
        for mask in ("24", "/24", "255.255.255.0"):
            self.assertEqual(scope("192.0.2.10", mask), scope("192.0.2.0/24"))
        self.assertEqual(scope("192.0.2.1").prefixlen, 32)

    def test_boundaries(self):
        for prefix, count in ((0, 4294967294), (24, 254), (30, 2), (31, 2), (32, 1)):
            first, last, total = address_range(scope("192.0.2.11", str(prefix)))
            self.assertEqual(total, count)
            self.assertEqual(int(last) - int(first) + 1, count)

    def test_invalid(self):
        for address, mask in [("256.0.0.0", ""), ("", "24"), ("192.0.2.1/25", "24"),
                              ("192.0.2.1", "33"), ("192.0.2.1", "255.0.255.0"),
                              ("192.0.2.1/", ""), ("192.0.2.1//22", ""), ("::1", "")]:
            with self.subTest(address=address, mask=mask), self.assertRaises(ValueError):
                scope(address, mask)

    def test_exact_address_and_subnet(self):
        devices = [Device(IP("192.0.2." + end)) for end in ("10", "1", "129", "2")]
        self.assertEqual(select(devices, scope("192.0.2.1")), [devices[1]])
        self.assertEqual(select(devices, scope("192.0.2.1/25")), [devices[i] for i in (1, 3, 0)])

    def test_ports(self):
        self.assertEqual(parse_ports("443,80,80"), (80, 443))
        self.assertEqual(parse_ports("-"), ())
        for invalid in ("0", "-1", "65536", "80,,443", "abc", "80.5"):
            with self.assertRaises(ValueError):
                parse_ports(invalid)

    def test_comparison(self):
        a, b, c = [IP(f"192.0.2.{i}") for i in (1, 2, 3)]
        changes = compare([Device(a), Device(b)], [Device(b, name="Yeni"), Device(c)])
        self.assertEqual([x.status for x in changes], ["Doğrulanamadı", "Değişti", "Eklendi"])
        self.assertEqual(compare([Device(c)], [Device(c)]), [])

    def test_local_config_formats(self):
        mac = "en0: flags=1\n\tinet 192.0.2.1 netmask 0xffffff00 broadcast 192.0.2.255"
        linux = '[{"ifname":"eth0","addr_info":[{"family":"inet","local":"192.0.2.1","prefixlen":24}]}]'
        self.assertEqual(list(local.mac_addresses(mac)), [("en0","192.0.2.1","255.255.255.0")])
        self.assertEqual(list(local.linux_addresses(linux)), [("eth0","192.0.2.1","24")])

    def test_subnet_suggestion_uses_local_route_and_safe_fallback(self):
        with patch("avci.local.interfaces", return_value=[("en0", "192.168.20.14", "24")]):
            self.assertEqual(local.suggest_prefix("192.168.20.88"), ("24", "yerel arayüz /24"))
            self.assertEqual(local.suggest_prefix("10.7.8.9"), ("24", "özel adres için /24 varsayımı"))
            self.assertEqual(local.suggest_prefix("8.8.8.8"), ("32", "tek adres için /32 varsayımı"))
        self.assertEqual(local.suggest_prefix("bad"), (None, ""))

    def test_app_autofills_mask_from_ip(self):
        app = App()
        app.inputs[0].value = "192.168.20.88"
        app.inputs[0].pos = len(app.inputs[0].value)
        with patch("avci.local.interfaces", return_value=[("en0", "192.168.20.14", "24")]):
            self.assertTrue(app.autofill_mask())
        self.assertEqual(app.inputs[1].value, "24")
        self.assertIn("otomatik", app.message)

    @patch("avci.local.interfaces", return_value=[])
    def test_private_dot_zero_updates_preview_before_enter(self, interfaces):
        app = App()
        for key in "10.252.10.0":
            app.handle(key)
        self.assertEqual(app.inputs[1].value, "24")
        self.assertEqual(str(app.draft()), "10.252.10.0/24")
        interfaces.assert_called_once()
        app.handle("\r")
        self.assertEqual(app.focus, 2)

    @patch("avci.local.interfaces", return_value=[])
    def test_explicit_prefix_and_manual_edit_override_suggestion(self, _):
        app = App()
        for key in "10.252.10.0/23":
            app.handle(key)
        self.assertEqual(app.inputs[1].value, "")
        self.assertEqual(str(app.draft()), "10.252.10.0/23")
        for key in "\x0c10.252.10.0\t255.255.255.128":
            app.handle(key)
        self.assertEqual(str(app.draft()), "10.252.10.0/25")
        self.assertFalse(app.auto_mask)

    @patch("avci.local.interfaces", return_value=[("vpn", "10.0.0.1", "8"),
                                                  ("en0", "10.252.10.42", "24")])
    def test_most_specific_local_mask_and_edit_back_to_single_ip(self, _):
        app = App()
        for key in "10.252.10.0":
            app.handle(key)
        self.assertEqual(str(app.draft()), "10.252.10.0/24")
        for key in "\x7f15":
            app.handle(key)
        self.assertEqual(str(app.draft()), "10.252.10.15/32")
        self.assertFalse(app.auto_mask)

    def test_no_automatic_expansion_for_other_inputs(self):
        for address in ("10.0", "10.1.2.15", "10.300.1.0", "172.32.1.0", "8.8.8.0"):
            self.assertFalse(local.private_network_input(address))


class ReportTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.a = Device(IP("192.0.2.1"), "çalışma", vendor="A;B", ports=(22, 80, 443),
                        title="=Portal | <Home>", tls="site", labels="Şube", tech="nginx, PHP")
        self.b = Device(IP("192.0.2.10"), ports=(80, 443))

    def test_round_trip_and_permissions(self):
        for fmt in ("CSV", "JSON"):
            for rows in ([], [Device(self.a.ip)], [self.a, self.b]):
                path = reports.save(self.folder, fmt, rows)
                self.assertEqual(reports.load(path), rows)
                self.assertEqual(path.stat().st_mode & 0o077, 0)
        self.assertEqual(len(list(self.folder.iterdir())), 6)

    def test_save_under_sudo_returns_file_to_invoking_user(self):
        with patch("avci.reports.os.geteuid", return_value=0), \
             patch.dict(os.environ, {"SUDO_USER": "goktugorgun", "SUDO_UID": "501", "SUDO_GID": "20"}), \
             patch("avci.reports.os.chown") as chown:
            path = reports.save(self.folder, "CSV", [self.a])
        chown.assert_called_once_with(path, 501, 20, follow_symlinks=False)

    def test_failed_owner_transfer_keeps_completed_reports_private(self):
        with patch("avci.reports._sudo_owner", return_value=(501, 20)), \
             patch("avci.reports.os.chown", side_effect=PermissionError):
            for fmt in reports.FORMATS:
                with self.subTest(fmt=fmt):
                    with self.assertRaisesRegex(OSError, "sahipliği devredilemedi") as error:
                        reports.save(self.folder, fmt, [self.a])
                    path, = self.folder.glob("*." + fmt.lower())
                    self.assertIn(str(path), str(error.exception))
                    self.assertEqual(path.stat().st_mode & 0o077, 0)
                    self.assertIn(str(self.a.ip), path.read_text())

    def test_deep_versions_match_by_port_and_protocol(self):
        def device(ports):
            host = {"ip": str(self.a.ip), "ports": ports}
            return Device(self.a.ip, ports=(22, 443), deep_host=host)

        ssh = {"port": 22, "version": "9.5"}
        web = {"port": 443, "protocol": "tcp", "version": "1.0"}
        old = device([ssh, web])
        reordered = device([web, dict(ssh, protocol="TCP", scripts={"banner": "other"})])
        self.assertEqual(compare([old], [reordered]), [])
        self.assertEqual(compare([old], [Device(self.a.ip, ports=(22, 443))]), [])
        new = device([dict(web, version="2.0"), dict(ssh, version="9.6")])
        previous = reports.load(reports.save(self.folder, "CSV", [old]))
        current = reports.load(reports.save(self.folder, "JSON", [new]))
        change, = compare(previous, current)
        self.assertEqual(change.status, "Değişti")
        self.assertEqual(change.version_changes,
                         (("22/tcp", "9.5", "9.6"), ("443/tcp", "1.0", "2.0")))

    @unittest.skipIf(os.geteuid() == 0, "root can read mode 000 files")
    def test_unreadable_report_explains_permission_problem(self):
        path = reports.save(self.folder, "CSV", [self.a])
        path.chmod(0)
        try:
            with self.assertRaisesRegex(ValueError, "izin yok.*sudo chown"):
                reports.load(path)
        finally:
            path.chmod(0o600)

    def test_legacy_csv(self):
        path = self.folder / "old.csv"
        path.write_text('sep=;\n"IP";"MAC";"VENDOR";"OPEN_PORTS";"CF";"TITLE";"SSL/TLS";"LABELS"\n'
                        '"192.0.2.1 (ad)";"-";"-";"80";" ";" ";" ";"-"\n', encoding="utf-8-sig")
        self.assertEqual(reports.load(path), [Device(self.a.ip, "ad", ports=(80,))])

    def test_incomplete_arp_rows_are_filtered_and_placeholders_removed(self):
        path = self.folder / "incomplete.csv"
        path.write_text('sep=;\n"IP";"MAC";"VENDOR";"OPEN_PORTS";"CF";"TITLE";"SSL/TLS";"LABELS"\n'
                        '"192.0.2.6";"(incomplete)";"((INCOMPLETE):00:00)";"";"20";"";"";""\n'
                        '"192.0.2.7";"(incomplete)";"((INCOMPLETE):00:00)";"443";"50";"Web";"";"WEB"\n'
                        '"192.0.2.8";"50:ff:20:ee:25:17";"Keenetic Limited";"80";"40";"";"";"WEB"\n',
                        encoding="utf-8-sig")
        rows = reports.load(path)
        self.assertEqual([d.ip for d in rows], [IP("192.0.2.7"), IP("192.0.2.8")])
        self.assertEqual((rows[0].mac, rows[0].vendor), ("", ""))
        self.assertEqual(rows[0].ports, (443,))
        self.assertEqual(rows[1].mac, "50:ff:20:ee:25:17")

    def test_escaping(self):
        path = reports.save(self.folder, "CSV", [self.a])
        with path.open(encoding="utf-8-sig") as stream:
            next(stream)
            header, row = csv.reader(stream, delimiter=";")
        self.assertEqual(len(header), len(row))
        self.assertTrue(row[5].startswith("'="))
        html = reports.save(self.folder, "HTML", [self.a]).read_text()
        self.assertIn("&lt;Home&gt;", html)
        self.assertNotIn("<Home>", html)

    def test_detail_round_trip_including_large_quoted_text(self):
        host = {"ip": str(self.b.ip), "ports": [{"port": 80, "version": "v1",
                "scripts": {"banner": 'örnek;"başlık"\n' + "x" * 140000}}],
                "scripts": {"sample": "test"}}
        row = Device(self.b.ip, ports=(80,), deep_host=host)
        old_limit = csv.field_size_limit()
        for path in (integration.export_csv(self.folder, [self.a, row]),
                     reports.save(self.folder, "JSON", [self.a, row])):
            first, second = reports.load(path)
            self.assertIsNone(first.deep_host)
            self.assertEqual(second.deep_host, host)
            self.assertEqual(csv.field_size_limit(), old_limit)

    def test_mismatched_detail_does_not_replace_inventory(self):
        app = App(reports.save(self.folder, "CSV", [self.a]))
        file = self.folder / "invalid.json"
        for host in ({"ip": str(self.a.ip), "ports": []},
                     {"ip": str(self.b.ip), "ports": [{"port": 10}]},
                     {"ip": str(self.b.ip), "ports": [], "scripts": []}):
            file.write_text(json.dumps([dict(ip=str(self.b.ip), deep_host=host)]))
            with self.assertRaises(ValueError):
                app.open_file(file)
            self.assertEqual(app.rows, [self.a])

    def test_summary(self):
        for rows, total in (([], 0), ([Device(self.a.ip, ports=(80,))], 1), ([self.a, self.b], 5)):
            path = reports.save(self.folder, "JSON", rows)
            self.assertEqual(json.loads(path.read_text())["service_count"], total)
            self.assertEqual(App(path).total, total)

    def test_corrupt_rows_do_not_replace_active_data(self):
        app = App(reports.save(self.folder, "CSV", [self.a]))
        path = self.folder / "bad.csv"
        for data in ("IP,NAME\n192.0.2.1,A,B", "IP\n192.0.2.1\n192.0.2.1", "IP\nwrong", "noheader"):
            path.write_text(data)
            with self.assertRaises(ValueError):
                app.open_file(path)
            self.assertEqual(app.rows, [self.a])

    def test_failed_write_removes_partial_file(self):
        with patch("avci.reports.write_html", side_effect=OSError):
            with self.assertRaises(OSError):
                reports.save(self.folder, "HTML", [self.a])
        self.assertFalse(list(self.folder.iterdir()))

    def test_filter_is_applied_to_both_reports(self):
        app = App(reports.save(self.folder, "CSV", [self.a, self.b]))
        app.open_file(reports.save(self.folder, "JSON", [self.a]), reference=True)
        self.assertEqual(len(app.changes), 1)
        for key in "k192.0.2.1/32\nf":
            app.handle(key)
        self.assertFalse(app.changes)
        self.assertEqual(app.total, 3)
