from ipaddress import IPv4Address
import unittest

from avci import deep
from avci.model import Device, compare, os_guess

XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="192.0.2.15" addrtype="ipv4"/>
    <hostnames><hostname name="sunucu-01" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="9.6" extrainfo="protocol 2.0"/>
        <script id="banner" output="SSH-2.0-OpenSSH_9.6"/>
      </port>
      <port protocol="tcp" portid="8080">
        <state state="closed"/>
        <service name="http"/>
      </port>
    </ports>
  </host>
  <host>
    <status state="up"/>
    <address addr="192.0.2.20" addrtype="ipv4"/>
    <address addr="02:00:00:00:00:20" addrtype="mac" vendor="Ornek Donanim"/>
    <hostnames><hostname name="portal.example" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="Apache httpd" version="2.4.58"/>
        <script id="http-title" output="Portal Giris"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="https" tunnel="ssl"/>
        <script id="ssl-cert" output="Subject: commonName=portal.example"/>
      </port>
    </ports>
    <hostscript><script id="smb-os-discovery" output="Windows Server 2022"/></hostscript>
  </host>
  <host><status state="down"/><address addr="192.0.2.30" addrtype="ipv4"/></host>
  <host><status state="up"/><address addr="192.0.2.40" addrtype="ipv4"/></host>
</nmaprun>
"""


class DeepParseTests(unittest.TestCase):
    def test_xml_becomes_structured_hosts_and_devices(self):
        report = deep.parse_xml(XML, "192.0.2.0/24")
        self.assertEqual(report["target"], "192.0.2.0/24")
        self.assertEqual([host["ip"] for host in report["hosts"]],
                         ["192.0.2.15", "192.0.2.20", "192.0.2.40"])
        first, second = report["hosts"][0], report["hosts"][1]
        self.assertEqual(first["hostname"], "sunucu-01")
        self.assertEqual([port["port"] for port in first["ports"]], [22])
        self.assertEqual(first["ports"][0]["product"], "OpenSSH")
        self.assertEqual(first["ports"][0]["version"], "9.6")
        self.assertIn("SSH-2.0", first["ports"][0]["scripts"]["banner"])
        self.assertEqual(second["mac"], "02:00:00:00:00:20")
        self.assertEqual(second["vendor"], "Ornek Donanim")
        self.assertEqual(second["scripts"]["smb-os-discovery"], "Windows Server 2022")
        devices = deep.devices_from_report(report)
        self.assertEqual([str(device.ip) for device in devices], ["192.0.2.15", "192.0.2.20"])
        self.assertEqual(devices[0].ports, (22,))
        self.assertEqual(devices[0].name, "sunucu-01")
        self.assertEqual(devices[0].labels, "🔐 SSH")
        self.assertNotIn("os", first)
        self.assertEqual(devices[1].ports, (80, 443))
        self.assertEqual(devices[1].mac, "02:00:00:00:00:20")
        self.assertEqual(devices[1].vendor, "Ornek Donanim")
        self.assertEqual(devices[1].title, "Portal Giris")
        self.assertEqual(devices[1].tls, "portal.example")
        self.assertEqual(devices[1].labels, "🌐 WEB")
        self.assertEqual(devices[0].name, "sunucu-01")
        self.assertEqual(deep.http_title(first), "")
        self.assertEqual(deep.certificate_cn(first), "")

    def test_detail_sections_include_versions_title_tls_and_scripts(self):
        report = deep.parse_xml(XML, "192.0.2.0/24")
        devices = deep.devices_from_report(report)
        hosts = deep.hosts_by_ip(report)
        sections = deep.deep_device_sections(hosts["192.0.2.20"], devices[1])
        headings = [heading for heading, _rows in sections]
        self.assertIn("AÇIK PORTLAR / SERVİSLER  ·  2", headings)
        self.assertIn("WEB & TLS", headings)
        self.assertIn("BETİK ÇIKTILARI", headings)
        self.assertNotIn("İŞLETİM SİSTEMİ", headings)
        ports = dict(sections[2][1])
        self.assertEqual(ports["80/tcp"], "http  ·  Apache httpd 2.4.58  ·  http://192.0.2.20")
        self.assertEqual(ports["443/tcp"], "https  ·  https://192.0.2.20")
        web = dict(sections[3][1])
        self.assertEqual(web["Web başlığı"], "Portal Giris")
        self.assertEqual(web["TLS sertifikası"], "portal.example")
        scripts = dict(sections[4][1])
        self.assertEqual(scripts["smb-os-discovery"], "Windows Server 2022")

    def test_marker_payload_ignores_leading_script_noise(self):
        payload = "banner\n[!] missing tool warning\n" + deep.DEEP_MARKER + "\n" + deep.report_json(XML, "192.0.2.0/24")
        self.assertEqual(deep.parse_payload(payload)["hosts"][0]["ip"], "192.0.2.15")
        with self.assertRaises(ValueError):
            deep.parse_payload("plain nmap output")
        with self.assertRaises(ValueError):
            deep.parse_payload(deep.DEEP_MARKER + "\nnot-json")
        with self.assertRaises(ValueError):
            deep.parse_xml("<nmaprun>", "192.0.2.0/24")

    def test_host_without_services_has_no_placeholder_label(self):
        report = {"target": "192.0.2.1", "hosts": [
            {"ip": "192.0.2.50", "hostname": "", "mac": "02:00:00:00:00:50",
             "vendor": "", "ports": [], "scripts": {}}]}
        devices = deep.devices_from_report(report)
        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0].ports, ())
        self.assertEqual(devices[0].labels, "")

    def test_os_matches_are_parsed_sorted_and_validated(self):
        xml = """<nmaprun><host><status state="up"/>
        <address addr="192.0.2.15" addrtype="ipv4"/><ports>
        <port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
        </ports><os>
        <osmatch name="Linux 5.4" accuracy="4" line="2"><osclass type="general purpose"
          vendor="Linux" osfamily="Linux" osgen="5.X" accuracy="4"/></osmatch>
        <osmatch name="Linux 5.15" accuracy="96" line="1"><osclass type="general purpose"
          vendor="Linux" osfamily="Linux" osgen="5.X" accuracy="96"/></osmatch>
        </os></host><host><status state="up"/>
        <address addr="192.0.2.16" addrtype="ipv4"/><ports>
        <port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>
        </ports><os></os></host></nmaprun>"""
        report = deep.parse_xml(xml, "192.0.2.0/24")
        first, second = report["hosts"]
        self.assertEqual([(item["name"], item["accuracy"]) for item in first["os"]],
                         [("Linux 5.4", 4), ("Linux 5.15", 96)])
        self.assertEqual(first["os"][1]["family"], "Linux")
        self.assertEqual(first["os"][1]["vendor"], "Linux")
        self.assertEqual(second["os"], [])
        devices = deep.devices_from_report(report)
        sections = deep.deep_device_sections(first, devices[0])
        properties = [("OS ailesi", "Linux"), ("Üretici", "Linux"),
                      ("Cihaz türü", "general purpose"), ("OS nesli", "5.X")]
        self.assertEqual(sections[1], ("İŞLETİM SİSTEMİ", [
            ("Tahmin", "Linux 5.15 · %96 güven"),
            *properties,
            ("Alternatif", "Linux 5.4 · %4 güven"),
            *properties,
        ]))
        self.assertEqual(deep.os_rows(second), [("Tahmin", "Tespit edilemedi")])
        self.assertEqual(deep.os_rows({"ip": "192.0.2.17"}), [])
        no_match = dict(deep.deep_device_sections(second, devices[1]))
        self.assertEqual(no_match["İŞLETİM SİSTEMİ"], [("Tahmin", "Tespit edilemedi")])
        without_os = {key: value for key, value in second.items() if key != "os"}
        self.assertNotIn("İŞLETİM SİSTEMİ",
                         [heading for heading, _rows in deep.deep_device_sections(without_os, devices[1])])
        valid = {"ip": "192.0.2.1", "ports": [], "scripts": {},
                 "os": [{"name": "Linux", "accuracy": 90, "family": "Linux",
                         "vendor": "Linux", "type": "general purpose", "osgen": "5.X"}]}
        self.assertIs(deep.validate_saved_host(valid, "192.0.2.1", ()), valid)
        for value in ("Linux", [{"name": "Linux", "accuracy": 101}],
                      [{"name": 1, "accuracy": 90}], [{"name": "Linux", "accuracy": "90"}],
                      [{"name": "Linux", "accuracy": True}]):
            with self.subTest(value=value), self.assertRaises(ValueError):
                deep.validate_saved_host(dict(valid, os=value), "192.0.2.1", ())

    def test_os_guess_participates_in_comparison(self):
        address = IPv4Address("192.0.2.15")

        def device(name="", accuracy=90):
            host = {"ip": str(address), "ports": []}
            if name:
                host["os"] = [{"name": name, "accuracy": accuracy}]
            return Device(address, deep_host=host)

        old, new = device("Linux 5.4", 80), device("Linux 5.15", 96)
        self.assertEqual(old, new)
        change, = compare([old], [new])
        self.assertEqual(change.status, "Değişti")
        self.assertEqual(change.os_changes,
                         (("Linux 5.4 · %80 güven", "Linux 5.15 · %96 güven"),))
        self.assertEqual(os_guess(new), "Linux 5.15 · %96 güven")
        self.assertEqual(compare([new], [new]), [])
        for missing in (device(), Device(address), Device(address, deep_host={"os": [], "ports": []})):
            self.assertEqual(compare([old], [missing]), [])
            self.assertEqual(compare([missing], [old]), [])

    def test_positive_nse_outputs_become_findings_without_false_positives(self):
        host = {
            "ip": "192.0.2.15",
            "hostname": "",
            "mac": "",
            "vendor": "",
            "scripts": {
                "smb-vuln-ms17-010": ("VULNERABLE:\nRemote Code Execution vulnerability\n"
                                      "State: VULNERABLE"),
            },
            "ports": [
                {"port": 80, "protocol": "tcp", "service": "http", "scripts": {
                    "http-title": "VULNERABLE app",
                    "http-vuln-cve2017-5638": ("VULNERABLE\nApache Struts Remote Code Execution Vulnerability\n"
                                               "State: VULNERABLE"),
                }},
                {"port": 443, "protocol": "tcp", "service": "https", "scripts": {
                    "ssl-heartbleed": "VULNERABLE:\nThe Heartbleed Bug\nState: VULNERABLE",
                    "ssl-poodle": "NOT VULNERABLE",
                }},
            ],
            "other_ports": [],
            "extra_ports": [],
        }
        self.assertEqual(deep.nse_findings(host), [
            ("smb-vuln-ms17-010", "VULNERABLE · Remote Code Execution vulnerability"),
            ("80 http-vuln-cve2017-5638",
             "VULNERABLE · Apache Struts Remote Code Execution Vulnerability"),
            ("443 ssl-heartbleed", "VULNERABLE · The Heartbleed Bug"),
        ])
        device = Device(IPv4Address("192.0.2.15"), deep_host=host)
        sections = dict(deep.deep_device_sections(host, device))
        self.assertEqual(sections["NSE BULGULARI"], deep.nse_findings(host))
        self.assertNotIn("443 ssl-poodle", dict(sections["NSE BULGULARI"]))
        self.assertNotIn("http-title", dict(sections["NSE BULGULARI"]))
        self.assertEqual(deep.nse_findings({"scripts": {"ssl-heartbleed": "NOT VULNERABLE"}}), [])


if __name__ == "__main__":
    unittest.main()
