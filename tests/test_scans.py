import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

from avci import deep, integration, scanner
from avci.model import scope
from avci.options import ENGINES, ScanOptions, option_args
from tests.environment import child_env


class PlanTests(unittest.TestCase):
    def test_normal_scan_saves_csv(self):
        plan = scanner.scan_plan(scope("192.0.2.0/24"))
        self.assertEqual(plan.args, ("192.0.2.0/24", "--save", *option_args(ScanOptions())))
        self.assertFalse(plan.stealth)
        self.assertFalse(plan.deep)
        self.assertIn("host_avcisi.sh", plan.argv[1])

    def test_stealth_scan_warms_arp(self):
        plan = scanner.scan_plan(scope("192.0.2.15"), stealth=True)
        self.assertEqual(plan.target, "192.0.2.15/32")
        self.assertEqual(plan.args, ("192.0.2.15/32", "--save", "--stealth",
                                     *option_args(ScanOptions(), stealth=True)))
        self.assertTrue(plan.stealth)
        self.assertEqual(plan.label, "Düşük Trafik Modu")

    def test_scan_requires_target(self):
        with self.assertRaises(ValueError):
            scanner.scan_plan(None)

    def test_deep_accepts_an_address_or_cidr_subnet(self):
        plan = scanner.deep_plan("192.0.2.15", "secret")
        self.assertEqual(plan.args, ("--deep", "192.0.2.15", "--deep-json"))
        self.assertTrue(plan.deep)
        self.assertEqual(plan.password, "secret")
        self.assertNotIn("secret", plan.argv)
        subnet = scanner.deep_plan("192.0.2.0/24")
        self.assertEqual(subnet.args, ("--deep", "192.0.2.0/24", "--deep-json"))
        self.assertTrue(subnet.deep)
        self.assertEqual(scanner.deep_plan("192.0.2.15/24").target, "192.0.2.0/24")
        for invalid in ("192.0.2.0/33", "192.0.2.0/24/1", "not-an-ip", "", "::1"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                scanner.deep_plan(invalid)

    def test_deep_uses_configured_port_list(self):
        plan = scanner.deep_plan("192.0.2.0/24", options=ScanOptions(ports="22,8000-8100"))
        self.assertEqual(plan.args, ("--deep", "192.0.2.0/24", "--engine", "auto",
                                     "--port-mode", "custom", "--ports", "22,8000-8100",
                                     "--rate", "3000", "--naabu-timeout", "300",
                                     "--naabu-retries", "1", "--rustscan-timeout", "60",
                                     "--rustscan-ulimit", "2000", "--rustscan-scan-order", "serial",
                                     "--nmap-timing", "4", "--nmap-min-rate", "500",
                                     "--httpx-timeout", "3", "--httpx-threads", "50", "--deep-json"))

    def test_deep_plan_forwards_engine_tuning_and_http_settings(self):
        for engine in ENGINES:
            with self.subTest(engine=engine):
                options = ScanOptions(engine=engine, port_mode="top100", warm_arp=True, intel=False,
                                      rate="111", naabu_timeout="222", naabu_retries="3",
                                      naabu_hard_timeout="30", rustscan_timeout="20",
                                      rustscan_ulimit="3000", rustscan_batch_size="64",
                                      rustscan_scan_order="random", nmap_timing="3",
                                      nmap_min_rate="250", httpx_timeout="9", httpx_threads="7")
                args = scanner.deep_plan("192.0.2.15", options=options).args
                pairs = list(zip(args, args[1:]))
                self.assertIn(("--engine", engine), pairs)
                self.assertNotIn("--warm-arp", args)
                if engine in ("auto", "naabu"):
                    for pair in (("--naabu-hard-timeout", "30"), ("--rate", "111"),
                                 ("--naabu-timeout", "222"), ("--naabu-retries", "3")):
                        self.assertIn(pair, pairs)
                else:
                    self.assertNotIn("--rate", args)
                    self.assertNotIn("--naabu-hard-timeout", args)
                if engine in ("auto", "rustscan"):
                    for pair in (("--rustscan-timeout", "20"), ("--rustscan-ulimit", "3000"),
                                 ("--rustscan-batch-size", "64"), ("--rustscan-scan-order", "random")):
                        self.assertIn(pair, pairs)
                else:
                    self.assertNotIn("--rustscan-ulimit", args)
                    self.assertNotIn("--rustscan-batch-size", args)
                # Deep scans always enrich with Nmap, so Nmap tuning applies for every engine.
                self.assertIn(("--nmap-timing", "3"), pairs)
                self.assertIn(("--nmap-min-rate", "250"), pairs)
                self.assertIn("--no-intel", args)
                self.assertNotIn("--httpx-timeout", args)
                self.assertNotIn("--os-detect", args)
                self.assertEqual(args[-1], "--deep-json")

    def test_deep_plan_forwards_httpx_and_os_detection_options(self):
        options = ScanOptions(engine="nmap", intel=True, httpx_timeout="9", httpx_threads="7",
                              httpx_rate_limit="12", follow_redirects=True, os_detect=True)
        args = scanner.deep_plan("192.0.2.15", options=options).args
        pairs = list(zip(args, args[1:]))
        for pair in (("--httpx-timeout", "9"), ("--httpx-threads", "7"),
                     ("--httpx-rate-limit", "12")):
            self.assertIn(pair, pairs)
        self.assertIn("--httpx-follow-redirects", args)
        self.assertIn("--os-detect", args)
        self.assertEqual(args[-1], "--deep-json")

    def test_nse_profile_is_only_forwarded_to_deep_plan(self):
        options = ScanOptions(nse_profile="vuln")
        normal = option_args(options)
        self.assertNotIn("--nse-profile", normal)
        self.assertNotIn("--nse-profile", option_args(options, stealth=True))
        deep = scanner.deep_plan("192.0.2.15", options=options).args
        pairs = list(zip(deep, deep[1:]))
        self.assertIn(("--nse-profile", "vuln"), pairs)
        self.assertNotIn("--nse-profile", scanner.deep_plan(
            "192.0.2.15", options=ScanOptions()).args)

    def test_speed_profile_is_only_forwarded_to_deep_plan(self):
        options = ScanOptions(speed_profile="aggressive")
        self.assertNotIn("--speed-profile", option_args(options))
        self.assertNotIn("--speed-profile", option_args(options, stealth=True))
        deep = scanner.deep_plan("192.0.2.15", options=options).args
        pairs = list(zip(deep, deep[1:]))
        self.assertIn(("--speed-profile", "aggressive"), pairs)
        self.assertNotIn("--speed-profile", scanner.deep_plan(
            "192.0.2.15", options=ScanOptions()).args)

    def test_timeout_limits_are_opt_in_and_deep_only(self):
        options = ScanOptions(timeout_limits=True)
        self.assertNotIn("--timeout-limits", option_args(options))
        self.assertNotIn("--timeout-limits", option_args(options, stealth=True))
        self.assertIn("--timeout-limits", scanner.deep_plan("192.0.2.15", options=options).args)
        self.assertNotIn("--timeout-limits", scanner.deep_plan(
            "192.0.2.15", options=ScanOptions()).args)


class OutputTests(unittest.TestCase):
    def test_progress_and_clean_lines(self):
        output = "\x1b[32m[1/6] Host\x1b[0m\r[3/6] Ports\n\r[6/6] Report\n"
        self.assertEqual(scanner.percent(output), 100)
        self.assertEqual(scanner.percent("nmap output"), None)
        self.assertEqual(scanner.last_line(output), "[6/6] Report")
        self.assertNotIn("\x1b", scanner.tail(output))
        noisy = ("NSOCK ERROR [10.5s] mksock_bind_addr(): Bind failed\n"
                 "Nmap scan report for 192.0.2.5\n")
        self.assertEqual(scanner.last_line(noisy), "Nmap scan report for 192.0.2.5")
        self.assertNotIn("NSOCK ERROR", scanner.tail(noisy))

    def test_saved_report_finds_last_printed_path(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "host avcisi rapor.csv"
            path.write_text("IP\n")
            output = ("[1/6] Starting\r[6/6] Report\n"
                      f"[+] CSV saved (Excel-ready): {path}\n")
            self.assertEqual(scanner.saved_report(output), path)
            self.assertIsNone(scanner.saved_report("[+] CSV saved (Excel-ready): /missing.csv"))


class ProcessTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)

    def script(self, text):
        path = self.folder / "fake.sh"
        path.write_text(text)
        return path

    def test_run_reads_stdout_and_returns_code(self):
        path = self.script("#!/usr/bin/env bash\necho one\necho two >&2\nexit 0\n")
        seen = []
        with patch.object(scanner.integration, "SCRIPT", path):
            result = scanner.run(scanner.Plan("x", ()), lambda output: seen.append(output) or True)
        self.assertEqual(result.returncode, 0)
        self.assertFalse(result.cancelled)
        self.assertIn("one", result.output)
        self.assertIn("two", result.output)
        self.assertTrue(seen)

    def test_nonzero_exit_is_reported(self):
        path = self.script("#!/usr/bin/env bash\necho 'no engine' >&2\nexit 3\n")
        with patch.object(scanner.integration, "SCRIPT", path):
            result = scanner.run(scanner.Plan("x", ()))
        self.assertEqual(result.returncode, 3)
        self.assertIn("no engine", result.output)

    def test_deep_password_goes_to_stdin_only(self):
        path = self.script("#!/usr/bin/env bash\n"
                           "if [[ \"${HOST_AVCISI_SUDO_STDIN:-0}\" == \"1\" ]]; then\n"
                           "  IFS= read -r pw\n"
                           "  printf 'pw=%s\\n' \"$pw\"\n"
                           "fi\n"
                           "echo done\n")
        plan = scanner.deep_plan("192.0.2.5", "s3cret")
        with patch.object(scanner.integration, "SCRIPT", path):
            result = scanner.run(plan)
        self.assertEqual(result.returncode, 0)
        self.assertIn("pw=s3cret", result.output)
        self.assertIn("done", result.output)

    def test_cancel_stops_process_group(self):
        path = self.script("#!/usr/bin/env bash\necho started\nsleep 5\necho late\n")

        def tick(output):
            return "started" not in output

        started = time.monotonic()
        with patch.object(scanner.integration, "SCRIPT", path):
            result = scanner.run(scanner.Plan("x", ()), tick, interval=0.01)
        self.assertTrue(result.cancelled)
        self.assertLess(time.monotonic() - started, 2)
        self.assertNotIn("late", result.output)

    def test_needs_password_uses_noninteractive_sudo(self):
        with patch.object(scanner.os, "geteuid", return_value=1000), \
             patch.object(scanner.shutil, "which", return_value="/usr/bin/sudo"), \
             patch.object(scanner.subprocess, "run") as run:
            run.return_value = subprocess.CompletedProcess([], 0)
            self.assertFalse(scanner.needs_password())
            run.return_value = subprocess.CompletedProcess([], 1)
            self.assertTrue(scanner.needs_password())


class DeepScriptTests(unittest.TestCase):
    def run_deep(self, target, password="s3cret\n", extra_args=("--engine", "nmap")):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            binary = folder / "bin"
            binary.mkdir()
            for name in ("httpx", "httpx-toolkit", "osascript", "notify-send"):
                stub = binary / name
                stub.write_text("#!/bin/sh\nexit 0\n")
                stub.chmod(0o755)
            sudo = binary / "sudo"
            sudo.write_text("#!/usr/bin/env bash\n"
                            "if [[ \"${1:-}\" == \"-n\" ]]; then exit 0; fi\n"
                            "if [[ \"${1:-}\" == \"-S\" ]]; then\n"
                            "  shift\n"
                            "  if [[ \"${1:-}\" == \"-p\" ]]; then shift 2; fi\n"
                            "  IFS= read -r pw\n"
                            "  printf 'sudo-password=%s\\n' \"$pw\" >&2\n"
                            "  exec \"$@\"\n"
                            "fi\n"
                            "exec \"$@\"\n")
            nmap = binary / "nmap"
            nmap.write_text("#!/usr/bin/env bash\n"
                            "if [[ \" $* \" == *\" -oX \"* ]]; then\n"
                            "  xml=\"\"; prev=\"\"\n"
                            "  for arg in \"$@\"; do\n"
                            "    if [[ \"$prev\" == \"-oX\" ]]; then xml=\"$arg\"; fi\n"
                            "    prev=\"$arg\"\n"
                            "  done\n"
                            "  cat > \"$xml\" <<'XML'\n"
                            "<?xml version=\"1.0\"?>\n"
                            "<nmaprun><host><status state=\"up\"/><address addr=\"192.0.2.5\" addrtype=\"ipv4\"/>"
                            "<ports><port protocol=\"tcp\" portid=\"22\"><state state=\"open\"/>"
                            "<service name=\"ssh\" product=\"OpenSSH\" version=\"9.6\"/>"
                            "<script id=\"banner\" output=\"SSH-2.0-OpenSSH_9.6\"/></port></ports></host></nmaprun>\n"
                            "XML\n"
                            "  exit 0\n"
                            "fi\n"
                            "printf 'fake-nmap args:'\n"
                            "printf ' [%s]' \"$@\"\n"
                            "printf '\\n'\n")
            sudo.chmod(0o755)
            nmap.chmod(0o755)
            env = child_env(folder, PATH=str(binary) + os.pathsep + os.environ.get("PATH", ""),
                            HOST_AVCISI_SUDO_STDIN="1")
            result = subprocess.run([str(integration.SCRIPT), "--deep", target, *extra_args],
                                    input=password, capture_output=True, text=True,
                                    env=env, timeout=20, check=True,
                                    cwd=str(integration.ROOT))
        return result.stdout + result.stderr

    def assert_sudo_input(self, output):
        if os.geteuid() == 0:
            self.assertNotIn("sudo-password=", output)
        else:
            self.assertIn("sudo-password=s3cret", output)

    def test_script_reads_ui_sudo_password_from_stdin(self):
        output = self.run_deep("192.0.2.5")
        self.assert_sudo_input(output)
        self.assertIn("[192.0.2.5]", output)
        self.assertIn("[--script]", output)
        self.assertIn("[http-title,http-headers,http-server-header,ssl-cert,banner,ssh-hostkey]", output)
        self.assertIn("[22,80,111,139,443,445,623,902,903,1433,1521,2049,2375,2376,3000,3306,3389,5000,5001,5432,5480,5601,5985,5986,6161,6379,8006,8080,8081,8443,9090,9100,9200,9443,10000,11211,17988,17990]", output)

    def test_script_deep_accepts_a_cidr_subnet(self):
        output = self.run_deep("192.0.2.0/24")
        self.assert_sudo_input(output)
        self.assertIn("[192.0.2.0/24]", output)
        self.assertIn("[--script]", output)

    def test_script_deep_json_is_machine_readable(self):
        output = self.run_deep("192.0.2.0/24", extra_args=("--engine", "nmap", "--deep-json"))
        payload = deep.parse_payload(output)
        self.assertEqual(payload["target"], "192.0.2.0/24")
        self.assertEqual(payload["hosts"][0]["ip"], "192.0.2.5")
        self.assertEqual(payload["hosts"][0]["ports"][0]["service"], "ssh")
        self.assertEqual(payload["hosts"][0]["ports"][0]["product"], "OpenSSH")
        self.assertIn("SSH-2.0-OpenSSH_9.6", payload["hosts"][0]["ports"][0]["scripts"]["banner"])


if __name__ == "__main__":
    unittest.main()
