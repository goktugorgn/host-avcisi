import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from avci import integration, reports, routes, scanner
from tests.environment import child_env


SCRIPT = integration.SCRIPT


class StealthScriptTests(unittest.TestCase):
    def run_scan(self, engine, folder, *, low_traffic=True, panel=False):
        binary = folder / "bin"
        binary.mkdir(exist_ok=True)
        logs = folder / "logs"
        logs.mkdir(exist_ok=True)

        def tool(name, body):
            path = binary / name
            path.write_text("#!/usr/bin/env bash\n" + body.replace("@LOG@", str(logs / f"{name}.log")))
            path.chmod(0o755)

        tool("nmap", 'printf "%s\\n" "$*" >> "@LOG@"\n'
                      '[[ -z "${HOST_AVCISI_REPORT_ROUTE:-}" ]] || exit 85\n'
                      'if [[ " $* " == *" -sn "* ]]; then\n'
                      '  echo "Nmap scan report for 127.0.0.1"\n'
                      '  echo "MAC Address: 02:AA:BB:CC:DD:EE (test)"\n'
                      '  echo "Nmap scan report for 127.0.0.2 [host down]"\n'
                      'else\n'
                      '  echo "Nmap scan report for 127.0.0.1"\n'
                      '  echo "8080/tcp open http"\n'
                      'fi\n'
                      'echo "Nmap done: 1 IP address (1 host up) scanned in 0.15 seconds"\n'
                      'echo "           Raw packets sent: 2 (88B) | Rcvd: 3 (120B)"\n')
        tool("naabu", 'printf "%s\\n" "$*" >> "@LOG@"\n'
                       'echo \'{"ip":"127.0.0.1","port":8080,"protocol":"tcp"}\'\n')
        tool("rustscan", 'printf "%s\\n" "$*" >> "@LOG@"\n'
                          'echo "127.0.0.1:8080"\n')
        tool("httpx", 'if [[ "$1" == "-h" ]]; then echo " -probe -stats -stats-interval "; exit 0; fi\n'
                      'printf "%s\\n" "$*" >> "@LOG@"\n'
                      'echo \'{"url":"http://127.0.0.1:8080","ip":"127.0.0.1","title":"Stealth Test","tech":["nginx"],"status_code":200}\'\n'
                      'echo \'{"url":"http://127.0.0.1:8080/help","title":"Help","status_code":404}\'\n')
        (binary / "httpx-toolkit").symlink_to("httpx")
        tool("arp", 'echo "? (127.0.0.1) at 00:11:22:33:44:55 on en0 ifscope [ethernet]"\n')
        for name in ("osascript", "notify-send", "ping"):
            tool(name, "exit 0\n")
        env = child_env(folder, PATH=str(binary) + os.pathsep + os.environ.get("PATH", ""))
        expected_route = None
        if not low_traffic:
            expected_route = routes.Route("127.0.0.1/32", "127.0.0.1", "local", "lo0")
            env["HOST_AVCISI_REPORT_ROUTE"] = json.dumps(expected_route.record())
        mode = ["--stealth", "--warm-arp"] if low_traffic else []
        command = [str(SCRIPT), "127.0.0.1/32", *mode, "--engine", engine,
                   "--ports", "8080", "--rate", "3000", "--naabu-retries", "3",
                   "--nmap-timing", "5", "--nmap-min-rate", "5000",
                   "--rustscan-batch-size", "4500", "--rustscan-scan-order", "serial",
                   "--httpx-threads", "50", "--httpx-timeout", "2", "--httpx-rate-limit", "100",
                   "--httpx-follow-redirects", "--no-progress", "--save"]
        if panel:
            env["HOST_AVCISI_PANEL"] = "1"
            command.remove("--no-progress")
            tool("sleep", "exit 0\n")
        result = subprocess.run(command, cwd=str(integration.ROOT), env=env,
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Total Alive", result.stdout)
        self.assertEqual("[Düşük Trafik Modu]" in result.stdout, low_traffic)
        self.assertNotIn("STEALTH MODE", result.stdout)
        saved = reports.load(scanner.saved_report(result.stdout))
        self.assertEqual([s.status_code for s in saved[0].web_services], [200, 404])
        if not low_traffic:
            self.assertEqual(saved[0].mac.lower(), "02:aa:bb:cc:dd:ee")
        self.assertEqual(saved.route, expected_route)
        self.assertEqual(saved.scan_info.selected, engine)
        self.assertEqual(saved.scan_info.actual, engine)
        self.assertEqual(saved.scan_info.mode, "low_traffic" if low_traffic else "normal")
        self.assertEqual(saved.scan_info.settings["httpx_threads"], "50")
        self.assertEqual(saved.scan_info.effective["httpx_threads"], "2" if low_traffic else "50")
        self.assertIn(saved.metrics.summary(), result.stdout)
        self.assertIsNone(saved.metrics.traffic_bytes)
        calls = 2 if engine == "nmap" else 1
        self.assertEqual(saved.metrics.nmap_raw_sent_packets, calls * 2)
        self.assertEqual(saved.metrics.nmap_raw_sent_bytes, calls * 88)
        return logs

    def test_httpx_live_output_in_normal_and_low_traffic(self):
        for low in (True, False):
            with self.subTest(low=low), tempfile.TemporaryDirectory() as temp:
                logs = self.run_scan("nmap", Path(temp), low_traffic=low, panel=True)
                args = (logs / "httpx.log").read_text()
                self.assertIn("-stats-interval 1", args)
                self.assertIn("-probe", args.split())

    def test_normal_counters_and_verbose_down_hosts(self):
        with tempfile.TemporaryDirectory() as temp:
            logs = self.run_scan("nmap", Path(temp), low_traffic=False)
            lines = (logs / "nmap.log").read_text().splitlines()
            self.assertEqual(len(lines), 2)
            self.assertTrue(all("-v" in line.split() for line in lines))
            self.assertNotIn("127.0.0.2", lines[-1])

    def test_naabu_stealth_caps_rate_retries_and_workers(self):
        with tempfile.TemporaryDirectory() as temp:
            logs = self.run_scan("naabu", Path(temp))
            args = logs.joinpath("naabu.log").read_text().splitlines()[-1]
            self.assertIn("-rate 150", args)
            self.assertIn("-retries 1", args)
            self.assertEqual("-s c" in args, os.geteuid() != 0)
            self.assertIn("-c 1", args)
            self.assertIn("-Pn", args)
            httpx = logs.joinpath("httpx.log").read_text().splitlines()[-1]
            self.assertIn("-threads 2", httpx)
            self.assertIn("-timeout 5", httpx)
            self.assertIn("-rl 5", httpx)
            self.assertIn("-retries 0", httpx)
            self.assertIn("-random-agent", httpx)
            self.assertIn("-disable-update-check", httpx)
            self.assertNotIn("-follow-redirects", httpx)

    def test_rustscan_stealth_uses_host_port_random_order_and_batch_cap(self):
        with tempfile.TemporaryDirectory() as temp:
            logs = self.run_scan("rustscan", Path(temp))
            args = logs.joinpath("rustscan.log").read_text().splitlines()[-1]
            self.assertIn("--host-port", args)
            self.assertIn("--scan-order random", args)
            self.assertIn("--tries 1", args)
            self.assertIn("-b 256", args)
            self.assertNotIn("serial", args)
            self.assertNotIn("--scan-order serial", args)

    def test_nmap_stealth_drops_min_rate_and_ping_uses_delay_and_random_order(self):
        with tempfile.TemporaryDirectory() as temp:
            logs = self.run_scan("nmap", Path(temp))
            lines = logs.joinpath("nmap.log").read_text().splitlines()
            port_scan = next(line for line in lines if "--open" in line)
            self.assertIn("-T2", port_scan)
            self.assertIn("--scan-delay 1s", port_scan)
            self.assertIn("--max-retries 1", port_scan)
            self.assertIn("--randomize-hosts", port_scan)
            self.assertIn("-Pn", port_scan)
            self.assertEqual("-sT" in port_scan, os.geteuid() != 0)
            self.assertNotIn("--min-rate", port_scan)
            self.assertNotIn("-D RND", port_scan)
            discovery = next(line for line in lines if "-sn" in line)
            self.assertIn("-PR", discovery)
            self.assertIn("--randomize-hosts", discovery)
            self.assertNotIn("-D RND", discovery)


if __name__ == "__main__":
    unittest.main()
