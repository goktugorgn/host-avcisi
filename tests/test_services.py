import io
from ipaddress import IPv4Address
import re
import unittest
from unittest.mock import patch

from avci import deep, html_report, integration, services
from avci.coverage import PortScope
from avci.model import Device
from avci.tui import App


class ServiceHintsTests(unittest.TestCase):
    def test_every_preset_port_has_a_hint(self):
        source = integration.SCRIPT.read_text()
        ports = set(map(int, re.search(r'^TOP100_PORTS="([^"]+)"', source, re.M)[1].split(",")))
        self.assertEqual(len(ports), 100)
        spec = re.search(r'^WELL_KNOWN_PORTS="([^"]+)"', source, re.M)[1]
        profile = PortScope("well_known", spec)
        self.assertIn("🧭", profile.label)
        self.assertIn("🧭", profile.brief)
        self.assertEqual(len(profile.numbers), 1089)
        self.assertTrue(ports <= profile.numbers)
        high = profile.numbers - set(range(1, 1024))
        self.assertEqual(len(high), 66)
        self.assertTrue(high <= services.TCP_HINTS.keys())
        for number in ports:
            icon, name, explanation = services.TCP_HINTS[number]
            self.assertTrue(not icon.isascii() and name and explanation)
        self.assertIn("DNS", services.hint(53))
        self.assertIn("Kerberos", services.hint(88))
        self.assertIn("TCP belirsiz", services.hint(5353))

    def test_observed_product_wins_and_udp_does_not_use_tcp_hints(self):
        host = {"ip": "192.0.2.1", "ports": [
            {"port": 88, "protocol": "tcp", "product": "Example", "version": "1"},
            {"port": 53, "protocol": "tcp", "service": "unknown"},
            {"port": 443, "protocol": "udp"}]}
        device, = deep.devices_from_report({"hosts": [host]})
        ports = dict(deep.deep_device_sections(host, device)[2][1])
        self.assertEqual(ports["88/tcp"], "Example 1")
        self.assertIn("🌍 DNS", ports["53/tcp"])
        self.assertNotIn("HTTPS", ports["443/udp"])
        self.assertEqual(services.popular_ports([device]), [(53, 1), (88, 1)])

    def test_popularity_counts_devices_not_duplicates_and_limits_to_100(self):
        a = Device(IPv4Address("192.0.2.1"), ports=tuple(range(1, 150)))
        b = Device(IPv4Address("192.0.2.2"), ports=(88, 88, 53))
        rows = services.popular_ports([a, b])
        self.assertEqual(len(rows), 100)
        self.assertEqual(rows[:3], [(53, 2), (88, 2), (1, 1)])
        self.assertEqual(services.popular_ports([]), [])

    def test_summary_and_html_use_visible_inventory(self):
        app = App()
        app.source = integration.SCRIPT
        app.devices = [Device(IPv4Address("192.0.2.1"), ports=(88, 53)),
                       Device(IPv4Address("198.51.100.1"), ports=(443,))]
        app.inputs[0].value = "192.0.2.1"
        app.screen = None
        with patch("avci.tui.dialogs.details") as dialog:
            app.dashboard()
        displayed = str(dialog.call_args.args[2])
        out = io.StringIO()
        html_report.write_html(out, app.rows, "test", 2)
        for text in (displayed, out.getvalue()):
            self.assertIn("🌍 DNS", text)
            self.assertIn("🎫 Kerberos", text)
            self.assertNotIn("🔒 HTTPS", text)
