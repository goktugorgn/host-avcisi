import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from avci import integration


SCRIPT = integration.SCRIPT


class StealthScriptTests(unittest.TestCase):
    def run_stealth(self, engine, folder):
        binary = folder / "bin"
        binary.mkdir(exist_ok=True)
        logs = folder / "logs"
        logs.mkdir(exist_ok=True)

        def tool(name, body):
            path = binary / name
            path.write_text("#!/usr/bin/env bash\n" + body.replace("@LOG@", str(logs / f"{name}.log")))
            path.chmod(0o755)

        tool("nmap", 'printf "%s\\n" "$*" >> "@LOG@"\n'
                      'if [[ " $* " == *" -sn "* ]]; then\n'
                      '  echo "Nmap scan report for 127.0.0.1"\n'
                      'else\n'
                      '  echo "Nmap scan report for 127.0.0.1"\n'
                      '  echo "8080/tcp open http"\n'
                      'fi\n')
        tool("naabu", 'printf "%s\\n" "$*" >> "@LOG@"\n'
                       'echo \'{"ip":"127.0.0.1","port":8080,"protocol":"tcp"}\'\n')
        tool("rustscan", 'printf "%s\\n" "$*" >> "@LOG@"\n'
                          'echo "127.0.0.1:8080"\n')
        tool("httpx", 'printf "%s\\n" "$*" >> "@LOG@"\n'
                      'echo \'{"url":"http://127.0.0.1:8080","ip":"127.0.0.1","title":"Stealth Test","tech":["nginx"]}\'\n')
        tool("arp", 'echo "? (127.0.0.1) at 00:11:22:33:44:55 on en0 ifscope [ethernet]"\n')
        tool("osascript", "exit 0\n")
        env = dict(os.environ, HOME=str(folder), PATH=str(binary) + os.pathsep + os.environ.get("PATH", ""))
        command = [str(SCRIPT), "127.0.0.1/32", "--stealth", "--warm-arp", "--engine", engine,
                   "--ports", "8080", "--rate", "3000", "--naabu-retries", "3",
                   "--nmap-timing", "5", "--nmap-min-rate", "5000",
                   "--rustscan-batch-size", "4500", "--rustscan-scan-order", "serial",
                   "--httpx-threads", "50", "--httpx-timeout", "2", "--httpx-rate-limit", "100",
                   "--httpx-follow-redirects", "--no-progress"]
        result = subprocess.run(command, cwd=str(integration.ROOT), env=env,
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Total Alive", result.stdout)
        return logs

    def test_naabu_stealth_caps_rate_retries_and_workers(self):
        with tempfile.TemporaryDirectory() as temp:
            logs = self.run_stealth("naabu", Path(temp))
            args = logs.joinpath("naabu.log").read_text().splitlines()[-1]
            self.assertIn("-rate 150", args)
            self.assertIn("-retries 1", args)
            self.assertIn("-s c", args)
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
            logs = self.run_stealth("rustscan", Path(temp))
            args = logs.joinpath("rustscan.log").read_text().splitlines()[-1]
            self.assertIn("--host-port", args)
            self.assertIn("--scan-order random", args)
            self.assertIn("--tries 1", args)
            self.assertIn("-b 256", args)
            self.assertNotIn("serial", args)
            self.assertNotIn("--scan-order serial", args)

    def test_nmap_stealth_drops_min_rate_and_ping_uses_delay_and_random_order(self):
        with tempfile.TemporaryDirectory() as temp:
            logs = self.run_stealth("nmap", Path(temp))
            lines = logs.joinpath("nmap.log").read_text().splitlines()
            port_scan = next(line for line in lines if "--open" in line)
            self.assertIn("-T2", port_scan)
            self.assertIn("--scan-delay 1s", port_scan)
            self.assertIn("--max-retries 1", port_scan)
            self.assertIn("--randomize-hosts", port_scan)
            self.assertIn("-Pn", port_scan)
            self.assertIn("-sT", port_scan)
            self.assertNotIn("--min-rate", port_scan)
            self.assertNotIn("-D RND", port_scan)
            discovery = next(line for line in lines if "-sn" in line)
            self.assertIn("-PR", discovery)
            self.assertIn("--randomize-hosts", discovery)
            self.assertNotIn("-D RND", discovery)


if __name__ == "__main__":
    unittest.main()
