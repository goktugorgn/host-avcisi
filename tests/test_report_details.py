"""Exercise completed tool outputs only, without network access."""
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest

from avci import bridge, deep, details, integration, reports, web
from avci.model import scope, select
from tests.environment import isolated_env


class ReportDetailsTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)

    def test_all_httpx_endpoints_keep_status_and_identity(self):
        data = [
            {"input": "https://192.0.2.1:8443", "url": "https://example.invalid/login",
             "ip": "192.0.2.99", "status-code": "403", "title": "Admin\tpanel", "tech": ["B"],
             "tls": {"subject_dn": "CN=portal.invalid,O=Widgets"}},
            {"url": "http://192.0.2.1", "status_code": 301, "title": "<img>", "tech": ["A"]},
            {"url": "http://192.0.2.1:8080", "title": "No status"},
            {"url": "http://192.0.2.2:8080", "status_code": 200, "title": "Other"},
        ]
        source = io.StringIO("malformed\n" + "\n".join(json.dumps(row) for row in data))
        tsv = self.folder / "web.tsv"
        with tsv.open("w") as stream:
            web.write_summary(source, stream)
        lines = tsv.read_text().splitlines()
        self.assertEqual(len(lines), 2)
        ip, title, tls, tech, _ = lines[0].split("\t")
        fields = [ip + " (host)", "", "", "80,8080,8443", "", title, tls, "", tech]
        rows = bridge.decode_rows(("\0".join(fields) + "\0").encode(), tsv)
        services = rows[0].web_services
        self.assertEqual([(s.port, s.status_code) for s in services], [(80, 301), (8080, None), (8443, 403)])
        self.assertEqual(services[-1].tls, "portal.invalid")
        self.assertEqual(services[-1].title, "Admin panel")
        self.assertEqual(rows[0].tech, "A · B")
        self.assertIn("8443 · HTTP 403", dict(details.device_sections(rows[0])[-1][1]))
        csv = integration.export_csv(self.folder, rows)
        self.assertIn("HTTP_STATUS", csv.read_text())
        self.assertIn("8443 → 403", csv.read_text())
        loaded = reports.load(csv)
        self.assertEqual(loaded[0].web_services, services)
        path = reports.save(self.folder, "JSON", select(loaded, scope(ip)))
        self.assertEqual(reports.load(path)[0].web_services, services)
        html = reports.save(self.folder, "HTML", loaded).read_text()
        for text in ("HTTP 403", "HTTP 301", "HTTP —", "portal.invalid", "&lt;img&gt;"):
            self.assertIn(text, html)
        self.assertNotIn("Other", html)

    def test_invalid_web_data_is_rejected(self):
        for item in (True, {"port": 80, "url": "test", "status_code": "bad"}, {"port": 90000, "url": ""}):
            with self.assertRaises(ValueError):
                reports.from_row({"ip": "192.0.2.1", "web_services": [item]}, False)

    def test_deep_report_keeps_same_session_httpx_services(self):
        xml = """<nmaprun><host><status state="up"/>
        <address addr="192.0.2.1" addrtype="ipv4"/><ports>
        <port protocol="tcp" portid="8080"><state state="open"/>
        <service name="http" product="Apache httpd" version="2.4"/>
        <script id="http-title" output="Nmap Baslik"/></port>
        <port protocol="tcp" portid="8443"><state state="open"/>
        <service name="https" tunnel="ssl"/>
        <script id="ssl-cert" output="Subject: commonName=nmap.invalid"/></port>
        </ports></host></nmaprun>"""
        rows = [
            {"input": "http://192.0.2.1:8080", "url": "http://192.0.2.1:8080",
             "status_code": 200, "title": "Uygulama", "tech": ["React"]},
            {"input": "https://192.0.2.1:8443", "url": "https://192.0.2.1:8443/login",
             "status_code": 403, "title": "Yönetim", "tech": ["nginx"],
             "tls": {"subject_cn": "portal.invalid"}},
        ]
        tsv = self.folder / "deep-web.tsv"
        with tsv.open("w") as stream:
            web.write_summary(io.StringIO("\n".join(json.dumps(row) for row in rows)), stream)
        xml_path = self.folder / "deep.xml"
        xml_path.write_text(xml)
        output = io.StringIO()
        with isolated_env(self.folder), redirect_stdout(output):
            bridge.deep_finish(str(xml_path), "192.0.2.1", web_path=str(tsv))
        payload = deep.parse_payload(output.getvalue())
        services = payload["hosts"][0]["web_services"]
        self.assertEqual([(item["port"], item["status_code"]) for item in services],
                         [(8080, 200), (8443, 403)])
        device = deep.devices_from_report(payload)[0]
        self.assertEqual(device.title, "Uygulama · Yönetim")
        self.assertEqual(device.tls, "portal.invalid")
        self.assertEqual(device.tech, "React · nginx")
        self.assertEqual(len(device.web_services), 2)
        self.assertNotIn("web_services", device.deep_host)
        web_section = deep.deep_device_sections(device.deep_host, device)[-1]
        self.assertEqual(web_section[0], "WEB SERVİSLERİ · HTTPX")
        web_rows = dict(web_section[1])
        self.assertEqual(web_rows["8443 · HTTP 403"],
                         "https://192.0.2.1:8443/login  ·  Yönetim  ·  nginx  ·  TLS · portal.invalid")
        for fmt in ("CSV", "JSON"):
            loaded = reports.load(reports.save(self.folder, fmt, [device]))
            self.assertEqual(loaded[0].web_services, device.web_services)
            self.assertEqual(loaded[0].deep_host, device.deep_host)
        html = reports.save(self.folder, "HTML", [device]).read_text()
        for text in ("HTTP 403", "portal.invalid", "Yönetim", "Uygulama"):
            self.assertIn(text, html)
        fallback = json.loads(json.dumps(payload))
        fallback["hosts"][0]["web_services"] = [
            {"url": "http://192.0.2.1:8080", "port": 8080, "status_code": 200}]
        device = deep.devices_from_report(fallback)[0]
        self.assertEqual(device.title, "Nmap Baslik")
        self.assertEqual(device.tls, "nmap.invalid")

    def test_open_closed_and_grouped_states_are_separate(self):
        xml = """<nmaprun><host><address addrtype="ipv4" addr="192.0.2.1"/><ports>
        <port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/></port>
        <port protocol="tcp" portid="80"><state state="closed" reason="reset"/></port>
        <port protocol="tcp" portid="81"><state state="open|filtered" reason="no-response"/></port>
        <extraports state="filtered" count="7"><extrareasons reason="no-response" count="7"/></extraports>
        </ports></host><host><address addrtype="ipv4" addr="192.0.2.2"/><ports>
        <extraports state="filtered" count="10"><extrareasons reason="no-response" count="10"/></extraports>
        </ports></host><host><address addrtype="ipv4" addr="192.0.2.3"/><ports>
        <port protocol="tcp" portid="80"><state state="closed" reason="reset"/></port>
        </ports></host></nmaprun>"""
        rows = deep.devices_from_report(deep.parse_xml(xml, "192.0.2.0/24"))
        self.assertEqual(reports.summary(rows)[:2], (2, 1))
        self.assertEqual(rows[0].ports, (22,))
        self.assertEqual(rows[1].ports, ())
        self.assertEqual(len(rows.unconfirmed), 1)
        host = rows[0].deep_host
        self.assertEqual(host["ports"][0]["reason"], "syn-ack")
        self.assertEqual([p["state"] for p in host["other_ports"]], ["closed", "open|filtered"])
        self.assertEqual(host["extra_ports"][0]["count"], 7)
        self.assertEqual(dict(deep.state_rows(host))["80/tcp"], "closed · reset")
        for fmt in ("CSV", "JSON"):
            loaded = reports.load(reports.save(self.folder, fmt, rows))
            self.assertEqual(loaded[0].deep_host, host)
            self.assertEqual(loaded.unconfirmed, rows.unconfirmed)
            only = select(loaded, scope("192.0.2.2"))
            self.assertEqual(len(only), 0)
            self.assertEqual(reports.load(reports.save(self.folder, fmt, only)).unconfirmed, rows.unconfirmed)
            self.assertFalse(select(loaded, scope("192.0.2.1")).unconfirmed)
        html = reports.save(self.folder, "HTML", rows).read_text()
        for text in ("closed · reset", "open|filtered", "7 port (toplu)", "192.0.2.2", "2 cihaz · 1 açık port"):
            self.assertIn(text, html)
