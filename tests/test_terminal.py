"""Drive the real terminal application in a private, local pseudo-terminal."""
import fcntl
import json
import os
from pathlib import Path
import pty
import select
import struct
import subprocess
import sys
import tempfile
import termios
import time
import unittest

COMMAND = Path(__file__).resolve().parents[1] / "hostavcisi"


class TerminalTests(unittest.TestCase):
    def setUp(self):
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        self.home = Path(home.name)
        self.folder = self.home / "Documents" / "host_avcisi"
        self.folder.mkdir(parents=True)
        self.master, self.slave = pty.openpty()
        self.addCleanup(os.close, self.master)
        self.addCleanup(os.close, self.slave)
        fcntl.ioctl(self.slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
        command = [sys.executable, str(COMMAND)]
        if self._testMethodName in ("test_ping_from_terminal", "test_private_mask_preview"):
            # Only stub the local interface and ping executable, outside the application.
            command = [sys.executable, "-c", """
import sys
from unittest.mock import patch
sys.path.insert(0, sys.argv[1])
from avci import cli, reachability
from avci.model import Device
reachability.local.interfaces = lambda: [('test0', '10.0.1.1', '24')]
reachability._ping = lambda _, link, ip: (Device(ip, labels=reachability.REPLIED), 56)
with patch.object(reachability.Path, 'is_file', return_value=True):
    sys.argv = ['hostavcisi']
    raise SystemExit(cli.main())
""", str(COMMAND.parent)]
        elif self._testMethodName == "test_stealth_scan_and_deep_scan_from_terminal":
            # Stub only the child-process runner; the real TUI, scanner plan and CSV loader run.
            command = [sys.executable, "-c", """
import json
import sys
from pathlib import Path
from ipaddress import IPv4Address
from unittest.mock import patch
root, folder = Path(sys.argv[1]), Path(sys.argv[2])
sys.path.insert(0, str(root))
from avci import cli, deep, reports, scanner
from avci.model import Device

def fake_run(plan, tick=None, interval=0.05, *, on_start=None):
    (folder / "plan.txt").write_text("\\n".join(plan.args) + "\\n")
    if plan.deep:
        report = {"target": plan.target, "hosts": [{"ip": "192.0.2.15", "hostname": "", "mac": "",
                  "vendor": "", "scripts": {}, "ports": [{"port": 22, "protocol": "tcp",
                  "service": "ssh", "product": "OpenSSH", "version": "9.6", "extrainfo": "",
                  "tunnel": "", "scripts": {}}]}]}
        return scanner.Result(0, deep.DEEP_MARKER + "\\n" + json.dumps(report))
    path = reports.save(folder, "CSV", [Device(IPv4Address("192.0.2.15"), ports=(80, 443))], script=True)
    return scanner.Result(0, "[6/6] Report\\n[+] CSV saved (Excel-ready): " + str(path) + "\\n")

with patch.object(scanner, "run", fake_run), \\
     patch.object(scanner, "needs_password", return_value=False):
    sys.argv = ["hostavcisi"]
    raise SystemExit(cli.main())
""", str(COMMAND.parent), str(self.folder)]
        self.proc = subprocess.Popen(command, cwd=self.home,
            env=dict(os.environ, TERM="xterm-256color", HOME=str(self.home),
                     XDG_CONFIG_HOME=str(self.home / ".config"), PYTHONUTF8="1"),
            stdin=self.slave, stdout=self.slave, stderr=self.slave)
        self.addCleanup(self.stop)
        self.expect("güncelleme kontrol edilsin mi?")
        self.expect("Betik işlemleri", "\r")

    def stop(self):
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait()

    def expect(self, text, keys=""):
        if keys:
            os.write(self.master, keys.encode())
        deadline = time.monotonic() + 4
        output = bytearray()
        while text.encode() not in output and time.monotonic() < deadline:
            if select.select([self.master], [], [], 0.1)[0]:
                output.extend(os.read(self.master, 8192))
            elif self.proc.poll() is not None:
                break
        self.assertIn(text.encode(), output, output[-900:].decode(errors="replace"))

    def expect_all(self, texts, keys=""):
        if keys:
            os.write(self.master, keys.encode())
        deadline = time.monotonic() + 4
        output = bytearray()
        while (not all(text.encode() in output for text in texts)
               and time.monotonic() < deadline):
            if select.select([self.master], [], [], 0.1)[0]:
                output.extend(os.read(self.master, 8192))
            elif self.proc.poll() is not None:
                break
        for text in texts:
            self.assertIn(text.encode(), output, output[-900:].decode(errors="replace"))

    def quit(self):
        os.write(self.master, b"q")
        deadline = time.monotonic() + 3
        output = bytearray()
        while self.proc.poll() is None and time.monotonic() < deadline:
            if select.select([self.master], [], [], 0.05)[0]:
                output.extend(os.read(self.master, 8192))
        self.assertEqual(self.proc.poll(), 0, output[-900:].decode(errors="replace"))

    def produce_report(self):
        # Exercise the real shell output path without calling a network engine.
        rows = [("192.0.2.15 (Ofis)", "28:6F:B9:00:00:00", "-", "80,443", "40", "A | B", "", "Apple", ""),
                ("198.51.100.1", "-", "-", "22", "", "", "", "Enterprise", "")]
        data = "".join(value + "\0" for row in rows for value in row)
        completed = subprocess.run([str(COMMAND.parent / "host_avcisi.sh"), "--report-output"],
                                   input=data, capture_output=True, check=True, text=True,
                                   env=dict(os.environ, HOME=str(self.home)), cwd=self.home)
        self.assertEqual(completed.stdout.splitlines()[0], "2 3 1 0 0 0 0 1")

    def test_script_history_filter_summary_and_export(self):
        self.produce_report()
        self.expect("192.0.2.0/24", "192.0.2.15\t24\r")
        self.expect("Yeniden eskiye", "g")
        self.expect("kayıt okundu", "\r")
        self.expect("Kurumsal", "d")
        self.expect("Bulgular", "\r")
        self.expect("Betik raporunu kaydet", "r")
        self.expect("Rapor kaydedildi", " \t\t\r")
        self.expect("Kaydedildi", "\r")
        self.quit()
        saved, = self.folder.glob("*.json")
        data = json.loads(saved.read_text())
        self.assertEqual(data["devices"][0]["name"], "Ofis")
        self.assertEqual(data["devices"][0]["title"], "A | B")
        self.assertEqual(data["scope"], "192.0.2.0/24")
        self.assertEqual(data["service_count"], 2)

    def test_latest_mac_and_script_csv(self):
        self.produce_report()
        self.expect("kayıt okundu", "s")
        self.expect("MAC üreticisi", "m")
        self.expect("Nokia Shanghai", "\r")
        self.expect("Bulgular", "q")
        self.expect("Betik raporunu kaydet", "r")
        self.expect("Rapor kaydedildi", "\t\t\r")
        self.expect("Kaydedildi", "\r")
        self.quit()
        self.assertEqual(len(list(self.folder.glob("*.csv"))), 2)

    def test_reopen_skips_prompt_and_manual_check_can_be_declined(self):
        self.quit()
        self.proc = subprocess.Popen([sys.executable, str(COMMAND)], cwd=self.home,
            env=dict(os.environ, TERM="xterm-256color", HOME=str(self.home),
                     XDG_CONFIG_HOME=str(self.home / ".config"), PYTHONUTF8="1"),
            stdin=self.slave, stdout=self.slave, stderr=self.slave)
        self.expect("Betik işlemleri")
        self.expect("güncelleme kontrol edilsin mi?", "y")
        self.expect("Betik işlemleri", "\r")
        self.quit()

    def test_cancel_update_and_settings(self):
        self.expect("IEEE üretici listesi", "u")
        self.expect("Betik işlemleri", "\r")
        self.expect("masaüstü bildirimi açık", "n")
        self.expect("gizlenecek", "i")
        self.quit()

    def test_private_mask_preview(self):
        self.expect_all(["254 adres", "255.255.255.0", "Alt ağ /24 otomatik"], "10.252.10.0")
        self.quit()

    def test_ping_from_terminal(self):
        self.expect("2 yanıt", "10.0.1.0/30p")
        self.expect("Erişilebilirlik", "d")
        self.expect("Bulgular", "\r")
        self.expect("Ping raporunu kaydet", "r")
        self.expect("Rapor kaydedildi", " \t\t\r")
        self.expect("Kaydedildi", "\r")
        self.quit()
        saved, = self.folder.glob("*.json")
        data = json.loads(saved.read_text())
        self.assertEqual(data["ping"], {"replied": 2, "unanswered": 0, "errors": 0})
        self.assertEqual([d["ip"] for d in data["devices"]], ["10.0.1.1", "10.0.1.2"])

    def test_stealth_scan_and_deep_scan_from_terminal(self):
        self.expect("Düşük Trafik Modu açık", "192.0.2.15\t24z")
        self.expect("Düşük Trafik Modu tamamlandı", "t")
        plan = (self.folder / "plan.txt").read_text().splitlines()
        self.assertEqual(plan[:3], ["192.0.2.0/24", "--save", "--stealth"])
        self.assertIn("--warm-arp", plan)
        self.expect_all(["CİHAZ", "AÇIK PORTLAR / SERVİSLER", "TLS sertifikası"], "\r")
        self.expect("Bulgular", "\r")
        self.expect_all(["Tarama ayarları", "Her ikisi", "T+X"], "a")
        self.expect("naabu", " ")
        self.expect("Motor: naabu", "\x1b")
        self.expect("Derin tarama tamamlandı", "x")
        self.expect_all(["CİHAZ", "22/tcp", "OpenSSH 9.6"], "\r")
        self.expect("Bulgular", "\r")
        plan = (self.folder / "plan.txt").read_text().splitlines()
        self.assertEqual(plan, ["--deep", "192.0.2.15", "--engine", "naabu",
                                "--port-mode", "default", "--rate", "3000",
                                "--naabu-timeout", "300", "--naabu-retries", "1",
                                "--nmap-timing", "4", "--nmap-min-rate", "500",
                                "--httpx-timeout", "3", "--httpx-threads", "50", "--deep-json"])
        self.quit()

    def test_compare_service_version_in_table_and_details(self):
        for name, version in (("old", "9.5"), ("new", "9.6")):
            host = {"ip": "192.0.2.10", "ports": [{"port": 22, "version": version}]}
            row = {"ip": host["ip"], "ports": [22], "deep_host": host}
            (self.folder / (name + ".json")).write_text(json.dumps([row]))
        self.expect("Rapor aç", "o")
        self.expect("kayıt okundu", "new.json\r")
        self.expect("Önceki raporu seç", "b")
        self.expect_all(["Değişti", "22/tcp", "9.5 → 9.6"], "old.json\r")
        self.expect_all(["Sürüm", "9.5  →  9.6"], "\r")
        os.write(self.master, b"\r")
        self.quit()

    def test_open_and_compare(self):
        (self.folder / "new.csv").write_text("IP,OPEN_PORTS\n192.0.2.10,80\n")
        (self.folder / "old.csv").write_text("IP,OPEN_PORTS\n192.0.2.10,443\n")
        self.expect("Rapor aç", "o")
        self.expect("kayıt okundu", "new.csv\r")
        self.expect("Önceki raporu seç", "b")
        self.expect("Şimdi kapsam bilinmiyor", "old.csv\r")
        self.expect_all(["Şimdi kapsam bilinmiyor · 443", "Önce kapsam bilinmiyor · 80"], "\r")
        os.write(self.master, b"\r")
        self.quit()
