from html.parser import HTMLParser
from ipaddress import IPv4Address
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from avci import deep, reachability, reports
from avci.model import Device


class ReportParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.rows = []
        self.current = None
        self.tags = []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        if tag == "details":
            self.current = []
            self.rows.append(self.current)

    def handle_endtag(self, tag):
        if tag == "details":
            self.current = None

    def handle_data(self, text):
        if self.current is not None:
            self.current.append(text)


class HtmlReportTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.ip = IPv4Address("192.0.2.15")

    def render(self, devices):
        html = reports.save(self.folder, "HTML", devices).read_text(encoding="utf-8")
        parser = ReportParser()
        parser.feed(html)
        parser.close()
        self.assertEqual(len(parser.rows), len(devices))
        self.assertEqual(parser.tags.count("summary"), len(devices))
        self.assertFalse({"script", "link", "img", "iframe"} & set(parser.tags))
        return [" ".join(row) for row in parser.rows]

    def test_device_sections_and_long_values_stay_in_the_right_row(self):
        name = "uzun" * 120
        one = Device(self.ip, name, ports=(22, 53, 80, 111, 139, 443, 445, 9100),
                     title="<img src=x>", tls="demo.example", confidence="85")
        two = Device(self.ip + 1, "diğer kayıt")
        first, second = self.render([one, two])
        for row in (first, second):
            self.assertIn("CİHAZ", row)
            self.assertIn("WEB & TLS", row)
        for value in (name, "85 / 100", "demo.example",
                      "<img src=x>", "+2", "9100/tcp", "Printer / JetDirect"):
            self.assertIn(value, first)
            self.assertNotIn(value, second)
        self.assertIn("Açık port bilgisi yok.", second)

    def test_reopened_deep_report_preserves_full_script_text(self):
        banner = "a" * 600 + "\n</dd><script>örnek</script>"
        host = {"ip": str(self.ip), "ports": [
            {"port": 443, "product": "Demo", "version": "1.2",
             "scripts": {"banner": banner, "ssl-cert": "CN=demo.example"}}]}
        devices = deep.devices_from_report({"hosts": [host]})
        for fmt in ("CSV", "JSON"):
            path = reports.save(self.folder, fmt, devices)
            row, = self.render(reports.load(path))
            for value in ("Demo 1.2", "BETİK ÇIKTILARI", banner, "CN=demo.example"):
                self.assertIn(value, row)

    def test_ping_notes(self):
        states = (reachability.REPLIED, reachability.SILENT, reachability.FAILED)
        rows = self.render([Device(self.ip + i, labels=state) for i, state in enumerate(states)])
        for row, state in zip(rows, states):
            self.assertIn(reachability.NOTES[state], row)
            self.assertNotIn("SERVİSLER", row)

    def test_empty_report(self):
        self.assertEqual(self.render([]), [])
