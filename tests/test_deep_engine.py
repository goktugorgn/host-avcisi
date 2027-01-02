import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from avci import deep, integration
from tests.environment import child_env

XML = """<?xml version="1.0"?>
<nmaprun><host><status state="up"/><address addr="192.0.2.5" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.6"/></port>
<port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.25"/></port>
</ports></host></nmaprun>
"""


class DeepEngineScriptTests(unittest.TestCase):
    def run_deep(self, engine, folder, extra_args=(), *, panel=False, fail_first=False):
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
        tool("naabu", 'if [[ "$1" == "-h" ]]; then echo "-metrics-port"; exit 0; fi\n'
                       'printf "%s\\n" "$*" >> "@LOG@"\n'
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
                      '  printf \'%s\\n\' \'</ports>\' >> "$xml"\n'
                      '  os_flag=0\n'
                      '  for arg in "$@"; do if [[ "$arg" == "-O" ]]; then os_flag=1; fi; done\n'
                      '  if [[ "$os_flag" -eq 1 ]]; then\n'
                      '    printf \'%s\\n\' \'<os><osmatch name="Linux 5.15" accuracy="96" line="1"><osclass type="general purpose" vendor="Linux" osfamily="Linux" osgen="5.X" accuracy="96"/></osmatch></os>\' >> "$xml"\n'
                      '  fi\n'
                      '  printf \'%s\\n\' \'</host></nmaprun>\' >> "$xml"\n'
                      'fi\n'
                      'echo "Nmap done: 1 IP address (1 host up) scanned in 0.30 seconds"\n'
                      'echo "           Raw packets sent: 35 (1.540KB) | Rcvd: 22 (880B)"\n')
        if fail_first:
            tool("naabu", "exit 1\n")
        httpx_body = (
            'if [[ "$1" == "-h" ]]; then echo " -probe -stats -stats-interval "; exit 0; fi\n'
            'printf "%s\\n" "$*" >> "@LOG@"\n'
            'urls=""\n'
            'prev=""\n'
            'for arg in "$@"; do if [[ "$prev" == "-l" ]]; then urls="$arg"; fi; prev="$arg"; done\n'
            'if [[ -n "$urls" ]]; then\n'
            '  while IFS= read -r url; do\n'
            '    case "$url" in\n'
            '      https://192.0.2.5) printf \'%s\\n\' \'{"input":"https://192.0.2.5","url":"https://192.0.2.5","status_code":200,"title":"Portal","tech":["nginx"],"tls":{"subject_cn":"portal.example"}}\' ;;\n'
            '    esac\n'
            '  done < "$urls"\n'
            'fi\n'
        )
        tool("httpx", httpx_body)
        tool("httpx-toolkit", httpx_body)
        for name in ("osascript", "notify-send", "ping"):
            tool(name, "exit 0\n")
        scratch = folder / "temporary files"
        scratch.mkdir()
        env = child_env(folder, TMPDIR=str(scratch), PYTHONUTF8="1",
                        PATH=str(binary) + os.pathsep + os.environ.get("PATH", ""),
                        HOST_AVCISI_SUDO_STDIN="1", HOST_AVCISI_PANEL="1" if panel else "0")
        result = subprocess.run(
            [str(integration.SCRIPT), "--deep", "192.0.2.5", "--deep-json", "--engine", engine,
             *extra_args],
            cwd=str(integration.ROOT), env=env, input="pw\n", capture_output=True,
            text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(list(scratch.iterdir()), [])
        metrics = deep.devices_from_report(deep.parse_payload(result.stdout)).metrics
        self.assertGreaterEqual(metrics.duration_ms, 0)
        self.assertIsNone(metrics.traffic_bytes)
        self.assertEqual(metrics.nmap_raw_sent_packets, 35)
        self.assertEqual(metrics.nmap_raw_sent_bytes, 1540)
        info = deep.parse_payload(result.stdout)["scan_info"]
        self.assertEqual(info["mode"], "deep")
        self.assertEqual(info["settings"]["engine"], engine)
        self.assertIn("nmap", info["stages"])
        if fail_first:
            self.assertEqual(info["attempts"], ["naabu", "rustscan"])
            self.assertEqual(info["actual_engine"], "rustscan")
            self.assertTrue(info["fallback"])
        else:
            self.assertEqual(info["attempts"], ["naabu" if engine == "auto" else engine])
            self.assertFalse(info["fallback"])
        return logs, result

    def test_fallback_recorded_separately_from_analysis(self):
        with tempfile.TemporaryDirectory() as folder:
            self.run_deep("auto", Path(folder), fail_first=True)

    def httpx_log(self, logs):
        for name in ("httpx-toolkit.log", "httpx.log"):
            path = logs / name
            if path.exists():
                return path.read_text()
        self.fail("HTTPX was not invoked")

    def assert_nmap_only_open_ports(self, logs):
        nmap_lines = logs.joinpath("nmap.log").read_text().splitlines()
        deep_line = next(line for line in nmap_lines if "-oX" in line)
        self.assertIn("-p 22,443", deep_line)
        self.assertIn("-sV", deep_line)
        self.assertIn("--script", deep_line)
        self.assertIn("-T4", deep_line)
        self.assertIn("--min-rate 500", deep_line)
        self.assertNotIn("--script-timeout", deep_line)
        self.assertNotIn("--host-timeout", deep_line)
        self.assertNotIn("-O", deep_line.split())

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

    def test_naabu_progress_is_optional(self):
        for panel, extra, metrics in ((True, (), True), (False, (), False),
                                      (True, ("--no-progress",), False)):
            with self.subTest(panel=panel, extra=extra), tempfile.TemporaryDirectory() as folder:
                logs, _ = self.run_deep("naabu", Path(folder), extra, panel=panel)
                args = (logs / "naabu.log").read_text().split()
                self.assertEqual("-metrics-port" in args, metrics)
                self.assertEqual("-silent" in args, not metrics)
                self.assertIn("-json", args)

    def test_periodic_stats_only_when_panel_enabled(self):
        for engine in ("nmap", "naabu", "rustscan"):
            for panel in (True, False):
                with self.subTest(engine=engine, panel=panel), tempfile.TemporaryDirectory() as folder:
                    logs, _ = self.run_deep(engine, Path(folder), panel=panel)
                    args = (logs / "nmap.log").read_text()
                    self.assertEqual("--stats-every 2s" in args, panel)

    def test_direct_nmap_includes_metrics(self):
        with tempfile.TemporaryDirectory() as temp:
            self.run_deep("nmap", Path(temp))

    def test_httpx_live_output_only_for_enabled_panel(self):
        for panel, extra, enabled in ((True, (), True), (False, (), False),
                                      (True, ("--no-progress",), False)):
            with self.subTest(panel=panel, extra=extra), tempfile.TemporaryDirectory() as folder:
                logs, result = self.run_deep("nmap", Path(folder), extra, panel=panel)
                args = self.httpx_log(logs)
                self.assertEqual("-stats-interval 1" in args, enabled)
                self.assertEqual("-probe" in args.split(), enabled)
                self.assertEqual(len(deep.parse_payload(result.stdout)["hosts"][0]["web_services"]), 1)

    def test_deep_runs_httpx_on_this_sessions_open_web_ports(self):
        with tempfile.TemporaryDirectory() as temp:
            logs, result = self.run_deep("rustscan", Path(temp))
            httpx_args = self.httpx_log(logs).splitlines()[-1]
            self.assertIn("-silent", httpx_args)
            self.assertIn("-json", httpx_args)
            self.assertIn("-title", httpx_args)
            self.assertIn("-status-code", httpx_args)
            self.assertIn("-tech-detect", httpx_args)
            self.assertIn("-tls-grab", httpx_args)
            self.assertIn("-l ", httpx_args)
            payload = deep.parse_payload(result.stdout)
            services = payload["hosts"][0]["web_services"]
            self.assertEqual(services[0]["url"], "https://192.0.2.5")
            self.assertEqual(services[0]["port"], 443)
            self.assertEqual(services[0]["status_code"], 200)
            self.assertEqual(services[0]["title"], "Portal")
            self.assertEqual(services[0]["tech"], "nginx")
            self.assertEqual(services[0]["tls"], "portal.example")
            devices = deep.devices_from_report(payload)
            self.assertEqual(devices[0].title, "Portal")
            self.assertEqual(devices[0].tech, "nginx")
            self.assertEqual(devices[0].tls, "portal.example")
            self.assertNotIn("web_services", devices[0].deep_host)

    def test_deep_no_intel_skips_httpx(self):
        with tempfile.TemporaryDirectory() as temp:
            logs, result = self.run_deep("rustscan", Path(temp), extra_args=["--no-intel"])
            self.assertFalse((logs / "httpx.log").exists())
            self.assertFalse((logs / "httpx-toolkit.log").exists())
            self.assertNotIn("web_services", deep.parse_payload(result.stdout)["hosts"][0])

    def test_deep_forwards_naabu_tuning_and_nmap_timing(self):
        with tempfile.TemporaryDirectory() as temp:
            logs, result = self.run_deep("naabu", Path(temp), extra_args=[
                "--rate", "111", "--naabu-timeout", "456", "--naabu-retries", "2",
                "--nmap-timing", "3", "--nmap-min-rate", "250"])
            naabu_args = logs.joinpath("naabu.log").read_text().splitlines()[-1]
            for token in ("-rate 111", "-timeout 456", "-retries 2"):
                self.assertIn(token, naabu_args)
            nmap_line = next(line for line in logs.joinpath("nmap.log").read_text().splitlines()
                             if "-oX" in line)
            self.assertIn("-T3", nmap_line)
            self.assertIn("--min-rate 250", nmap_line)
            self.assertEqual(result.returncode, 0)

    def test_deep_forwards_rustscan_tuning(self):
        with tempfile.TemporaryDirectory() as temp:
            logs, result = self.run_deep("rustscan", Path(temp), extra_args=[
                "--rustscan-ulimit", "3000", "--rustscan-batch-size", "64",
                "--rustscan-scan-order", "random"])
            rustscan_args = logs.joinpath("rustscan.log").read_text().splitlines()[-1]
            for token in ("--ulimit 3000", "-b 64", "--scan-order random"):
                self.assertIn(token, rustscan_args)
            self.assertEqual(result.returncode, 0)

    def test_os_detect_flag_adds_nmap_o_and_structured_guess(self):
        with tempfile.TemporaryDirectory() as temp:
            logs, result = self.run_deep("nmap", Path(temp), extra_args=["--os-detect"])
            nmap_line = next(line for line in logs.joinpath("nmap.log").read_text().splitlines()
                             if "-oX" in line)
            self.assertIn(" -O ", f" {nmap_line} ")
            self.assertIn("--osscan-guess", nmap_line)
            payload = deep.parse_payload(result.stdout)
            self.assertEqual(payload["hosts"][0]["os"][0]["name"], "Linux 5.15")
            self.assertEqual(payload["hosts"][0]["os"][0]["accuracy"], 96)
            devices = deep.devices_from_report(payload)
            sections = deep.deep_device_sections(deep.hosts_by_ip(payload)["192.0.2.5"],
                                                 devices[0])
            self.assertEqual(dict(sections[1][1])["Tahmin"], "Linux 5.15 · %96 güven")

    def test_nse_profiles_control_the_nmap_script_argument(self):
        base = "http-title,http-headers,http-server-header,ssl-cert,banner,ssh-hostkey"
        expected = {
            "standard": base,
            "discovery": base + ",discovery",
            "vuln": base + ",vuln",
            "auth": base + ",auth",
            "full": base + ",discovery,vuln,auth",
        }
        for profile, scripts in expected.items():
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as temp:
                extra = [] if profile == "standard" else ["--nse-profile", profile]
                logs, result = self.run_deep("nmap", Path(temp), extra_args=extra)
                nmap_line = next(line for line in logs.joinpath("nmap.log").read_text().splitlines()
                                 if "-oX" in line)
                self.assertIn(f"--script {scripts}", nmap_line)
                self.assertEqual(result.returncode, 0)

    def test_deep_speed_profiles_control_nmap_rate_args_without_timeouts(self):
        cases = {
            "balanced": (["-T4", "--min-rate 500"], ["--script-timeout", "--host-timeout"]),
            "aggressive": (["-T4", "--min-rate 3000", "--max-retries 1"],
                           ["--min-rate 500", "--script-timeout", "--host-timeout"]),
            "low_trace": (["-T2", "--version-light", "--max-retries 1"],
                          ["--min-rate", "--script-timeout", "--host-timeout"]),
        }
        for profile, (present, absent) in cases.items():
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as temp:
                extra = [] if profile == "balanced" else ["--speed-profile", profile]
                logs, result = self.run_deep("nmap", Path(temp), extra_args=extra)
                nmap_line = next(line for line in logs.joinpath("nmap.log").read_text().splitlines()
                                 if "-oX" in line)
                for token in present:
                    self.assertIn(token, nmap_line)
                for token in absent:
                    self.assertNotIn(token, nmap_line)
                self.assertEqual(result.returncode, 0)

    def test_deep_timeout_limits_are_opt_in_per_profile(self):
        cases = [
            ("balanced", [], "60s", "300s"),
            ("aggressive", ["--speed-profile", "aggressive"], "20s", "120s"),
            ("low_trace", ["--speed-profile", "low_trace"], "60s", "300s"),
        ]
        for profile, extra, script_timeout, host_timeout in cases:
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as temp:
                logs, result = self.run_deep("nmap", Path(temp),
                                             extra_args=[*extra, "--timeout-limits"])
                nmap_line = next(line for line in logs.joinpath("nmap.log").read_text().splitlines()
                                 if "-oX" in line)
                self.assertIn(f"--script-timeout {script_timeout}", nmap_line)
                self.assertIn(f"--host-timeout {host_timeout}", nmap_line)
                self.assertEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
