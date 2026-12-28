from ipaddress import IPv4Address as IP
import unittest

from avci import details
from avci.model import Device


class ServiceDetailTests(unittest.TestCase):
    def setUp(self):
        self.device = Device(
            IP("192.168.2.11"), "depo-01", "90:09:d0:8a:2a:36", "Synology Incorporated",
            (443, 80, 8080, 22, 5000, 2049), "40", "Depolama Paneli",
            "depo-01.example", "WEB, SMB, NAS, Storage")

    def test_common_services_and_unknown_port(self):
        self.assertEqual(details.service_for(443), "HTTPS")
        self.assertEqual(details.service_for(17988), "HPE iLO")
        self.assertEqual(details.service_for(65535), "Bilinmeyen servis")

    def test_web_urls_mirror_script_scheme(self):
        self.assertEqual(details.web_url(IP("192.0.2.5"), 80), "http://192.0.2.5")
        self.assertEqual(details.web_url(IP("192.0.2.5"), 443), "https://192.0.2.5")
        self.assertEqual(details.web_url(IP("192.0.2.5"), 8080), "http://192.0.2.5:8080")
        self.assertEqual(details.web_url(IP("192.0.2.5"), 8443), "https://192.0.2.5:8443")
        self.assertEqual(details.web_url(IP("192.0.2.5"), 22), "")
        self.assertEqual(details.web_urls(self.device),
                         ["https://192.168.2.11", "http://192.168.2.11",
                          "http://192.168.2.11:8080", "http://192.168.2.11:5000"])

    def test_device_sections_show_every_known_field(self):
        sections = details.device_sections(self.device)
        self.assertEqual([heading for heading, _rows in sections],
                         ["CİHAZ", "ETİKETLER", "AÇIK PORTLAR / SERVİSLER  ·  6  ·  OLASI", "WEB & TLS"])
        identity = dict(sections[0][1])
        self.assertEqual(identity["IP adresi"], "192.168.2.11")
        self.assertEqual(identity["Cihaz adı"], "depo-01")
        self.assertEqual(identity["MAC adresi"], "90:09:d0:8a:2a:36")
        self.assertEqual(identity["Üretici"], "Synology Incorporated")
        self.assertEqual(identity["Güven puanı"], "40 / 100  ·  Düşük")
        self.assertEqual(dict(sections[1][1])["Etiketler"], "WEB  ·  SMB  ·  NAS  ·  Storage")
        ports = dict(sections[2][1])
        self.assertEqual(ports["443/tcp"], "🔒 HTTPS · TLS üzerinden web erişimi  ·  https://192.168.2.11")
        self.assertEqual(ports["8080/tcp"], "🌐 HTTP · Alternatif web servisi  ·  http://192.168.2.11:8080")
        self.assertIn("🔐 SSH", ports["22/tcp"])
        web = dict(sections[3][1])
        self.assertIn("https://192.168.2.11", web["Web adresleri"])
        self.assertEqual(web["Web başlığı"], "Depolama Paneli")
        self.assertEqual(web["TLS sertifikası"], "depo-01.example")

    def test_empty_fields_have_readable_placeholders(self):
        device = Device(IP("192.0.2.20"))
        sections = details.device_sections(device)
        identity = dict(sections[0][1])
        self.assertEqual(identity["Cihaz adı"], "—")
        self.assertEqual(identity["Güven puanı"], "—")
        self.assertEqual(sections[2][1], [("", "Açık port bilgisi yok.")])
        web = dict(sections[3][1])
        self.assertEqual(web, {"Web adresleri": "—", "Web başlığı": "—", "TLS sertifikası": "—",
                               "Teknolojiler": "—"})
        self.assertEqual(details.confidence_label("85"), "85 / 100  ·  Yüksek")
        self.assertEqual(details.confidence_label("50"), "50 / 100  ·  Orta")
        self.assertEqual(details.confidence_label("abc"), "abc")

    def test_hostname_context_contributes_emoji_labels(self):
        self.assertIn("🗃️ Storage", details.port_labels((), "nas-01.ofis"))
        self.assertIn("🖨️ Printer", details.port_labels((), "epson-printer"))
        self.assertIn("📹 CCTV", details.port_labels((), "kamera-giris"))
        labels = details.port_labels((22,), "web-01")
        self.assertIn("🔐 SSH", labels)
        self.assertIn("🌐 WEB", labels)


if __name__ == "__main__":
    unittest.main()
