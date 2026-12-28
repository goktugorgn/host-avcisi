import unittest

from avci import deep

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
        self.assertEqual(devices[0].labels, "ssh")
        self.assertEqual(devices[1].ports, (80, 443))
        self.assertEqual(devices[1].mac, "02:00:00:00:00:20")
        self.assertEqual(devices[1].vendor, "Ornek Donanim")
        self.assertEqual(devices[1].title, "Portal Giris")
        self.assertEqual(devices[1].tls, "portal.example")
        self.assertEqual(devices[1].labels, "http, https")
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


if __name__ == "__main__":
    unittest.main()
