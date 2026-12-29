import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from avci import deep, integration

XML = """<?xml version="1.0"?>
<nmaprun><host><status state="up"/><address addr="192.0.2.5" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.6"/></port>
<port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.25"/></port>
</ports></host></nmaprun>
"""


class DeepEngineScriptTests(unittest.TestCase):
    def run_deep(self, engine, folder):
        binary = folder / "bin"
        binary.mkdir(exist_ok=True)
        logs = folder / "logs"
        logs.mkdir(exist_ok=True)

        def tool(name, body):
            path = binary / name
            path.write_text("#!/usr/bin/env bash\n" + body.replace("@LOG@", str(logs / f"{name}.log")))
            path.chmod(0o755)

        tool("sudo", "if [[ \"${1:-}\" == \"-S\" ]]; then\n"
                     "  shift\n"
                     "  if [[ \"${1:-}\" == \"-p\" ]]; then shift 2; fi\n"
                     "  IFS= read -r pw\n"
                     "  exec \"$@\"\n"
                     "fi\n"
                     "exec \"$@\"\n")
        tool("rustscan", 'printf "%s\\n" "$*" >> "@LOG@"\n'
                          'echo "192.0.2.5:22"\necho "192.0.2.5:443"\n')
        tool("naabu", 'printf "%s\\n" "$*" >> "@LOG@"\n'
                       'echo \'{"ip":"192.0.2.5","port":22}\'\n'
                       'echo \'{"ip":"192.0.2.5","port":443}\'\n')
        tool("nmap", 'printf "%s\\n" "$*" >> "@LOG@"\n'
                      'xml=""\n'
                      'prev=""\n'
                      'for arg in "$@"; do if [[ "$prev" == "-oX" ]]; then xml="$arg"; fi; prev="$arg"; done\n'
                      'if [[ -n "$xml" ]]; then\n'
                      '  printf \'%s\\n\' \'<?xml version="1.0"?>\' > "$xml"\n'
                      '  printf \'%s\\n\' \'<nmaprun><host><status state="up"/><address addr="192.0.2.5" addrtype="ipv4"/><ports>\' >> "$xml"\n'
                      '  printf \'%s\\n\' \'<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.6"/></port>\' >> "$xml"\n'
                      '  printf \'%s\\n\' \'<port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.25"/></port>\' >> "$xml"\n'
                      '  printf \'%s\\n\' \'</ports></host></nmaprun>\' >> "$xml"\n'
                      'fi\n'
                      'echo "Nmap done: 1 IP address (1 host up) scanned in 0.30 seconds"\n'
                      'echo "           Raw packets sent: 35 (1.540KB) | Rcvd: 22 (880B)"\n')
        tool("osascript", "exit 0\n")
        scratch = folder / "temporary files"
        scratch.mkdir()
        env = dict(os.environ, HOME=str(folder), TMPDIR=str(scratch), PYTHONUTF8="1",
                   PATH=str(binary) + os.pathsep + os.environ.get("PATH", ""),
                   HOST_AVCISI_SUDO_STDIN="1")
        result = subprocess.run(
            [str(integration.SCRIPT), "--deep", "192.0.2.5", "--deep-json", "--engine", engine],
            cwd=str(integration.ROOT), env=env, input="pw\n", capture_output=True,
            text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(list(scratch.iterdir()), [])
        metrics = deep.devices_from_report(deep.parse_payload(result.stdout)).metrics
        self.assertGreaterEqual(metrics.duration_ms, 0)
        self.assertIsNone(metrics.traffic_bytes)
        self.assertEqual(metrics.nmap_raw_sent_packets, 35)
        self.assertEqual(metrics.nmap_raw_sent_bytes, 1540)
        return logs, result

    def assert_nmap_only_open_ports(self, logs):
        nmap_lines = logs.joinpath("nmap.log").read_text().splitlines()
        deep_line = next(line for line in nmap_lines if "-oX" in line)
        self.assertIn("-p 22,443", deep_line)
        self.assertIn("-sV", deep_line)
        self.assertIn("--script", deep_line)

    def test_rustscan_engine_pre_scans_then_nmap_enriches(self):
        with tempfile.TemporaryDirectory() as temp:
            logs, result = self.run_deep("rustscan", Path(temp))
            rs_args = logs.joinpath("rustscan.log").read_text().splitlines()[-1]
            self.assertIn("--host-port", rs_args)
            self.assertIn("-a 192.0.2.5", rs_args)
            self.assert_nmap_only_open_ports(logs)
            payload = deep.parse_payload(result.stdout)
            self.assertEqual(payload["tcp_scope"]["mode"], "default")
            self.assertEqual(len(payload["tcp_scope"]["ports"].split(",")), 38)
            self.assertEqual(payload["hosts"][0]["ip"], "192.0.2.5")
            self.assertEqual([port["port"] for port in payload["hosts"][0]["ports"]], [22, 443])

    def test_naabu_engine_pre_scans_then_nmap_enriches(self):
        with tempfile.TemporaryDirectory() as temp:
            logs, result = self.run_deep("naabu", Path(temp))
            naabu_args = logs.joinpath("naabu.log").read_text().splitlines()[-1]
            self.assertIn("-host 192.0.2.5", naabu_args)
            self.assertIn("-json", naabu_args)
            self.assert_nmap_only_open_ports(logs)
            payload = deep.parse_payload(result.stdout)
            self.assertEqual(payload["hosts"][0]["ports"][0]["service"], "ssh")

    def test_auto_engine_prefers_naabu_for_deep(self):
        with tempfile.TemporaryDirectory() as temp:
            logs, result = self.run_deep("auto", Path(temp))
            self.assertTrue(logs.joinpath("naabu.log").exists())
            self.assert_nmap_only_open_ports(logs)
            self.assertEqual(deep.parse_payload(result.stdout)["hosts"][0]["ip"], "192.0.2.5")

    def test_direct_nmap_includes_metrics(self):
        with tempfile.TemporaryDirectory() as temp:
            self.run_deep("nmap", Path(temp))


if __name__ == "__main__":
    unittest.main()
