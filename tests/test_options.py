import unittest
from unittest.mock import Mock, patch
import curses

from avci import dialogs, scanner
from avci.model import scope
from avci.options import (ENGINES, FIELD_SPECS, ScanOptions, option_args, sections_for,
                          validate_options)


class OptionTests(unittest.TestCase):
    def test_defaults_match_script_defaults(self):
        args = option_args(ScanOptions())
        self.assertEqual(args[:2], ["--engine", "auto"])
        self.assertIn(("--port-mode", "default"), list(zip(args, args[1:])))
        for pair in (("--rate", "3000"), ("--naabu-timeout", "300"),
                     ("--naabu-retries", "1"), ("--rustscan-timeout", "60"),
                     ("--rustscan-ulimit", "2000"), ("--rustscan-scan-order", "serial"),
                     ("--nmap-timing", "4"), ("--nmap-min-rate", "500"),
                     ("--httpx-timeout", "3"), ("--httpx-threads", "50")):
            self.assertIn(pair, list(zip(args, args[1:])))
        self.assertNotIn("--ports", args)
        self.assertNotIn("--no-intel", args)
        self.assertNotIn("--httpx-rate-limit", args)

    def test_port_modes_select_default_top100_well_known_or_custom(self):
        top = option_args(ScanOptions(port_mode="top100"))
        self.assertEqual(top[top.index("--port-mode") + 1], "top100")
        self.assertNotIn("--ports", top)
        well = option_args(ScanOptions(port_mode="well_known"))
        self.assertEqual(well[well.index("--port-mode") + 1], "well_known")
        custom = option_args(ScanOptions(port_mode="custom", ports="22, 8000-8100"))
        self.assertEqual(custom[custom.index("--port-mode") + 1], "custom")
        self.assertEqual(custom[custom.index("--ports") + 1], "22,8000-8100")
        legacy = validate_options(ScanOptions(ports="22,443"))
        self.assertEqual(legacy.port_mode, "custom")
        self.assertEqual(validate_options(ScanOptions(port_mode="top100", ports="22")).ports, "")
        with self.assertRaises(ValueError):
            validate_options(ScanOptions(port_mode="custom"))
        with self.assertRaises(ValueError):
            validate_options(ScanOptions(port_mode="masscan"))

    def test_engines_only_send_their_own_tuning(self):
        naabu = option_args(ScanOptions(engine="naabu", rate="500", naabu_timeout="700"))
        self.assertIn("--rate", naabu)
        self.assertNotIn("--rustscan-ulimit", naabu)
        self.assertNotIn("--nmap-timing", naabu)
        rustscan = option_args(ScanOptions(engine="rustscan", rustscan_ulimit="4000",
                                           rustscan_batch_size="500", rustscan_scan_order="random"))
        self.assertIn("--rustscan-ulimit", rustscan)
        self.assertIn("--rustscan-batch-size", rustscan)
        self.assertIn("--rustscan-scan-order", rustscan)
        self.assertNotIn("--rate", rustscan)
        self.assertNotIn("--nmap-min-rate", rustscan)
        nmap = option_args(ScanOptions(engine="nmap", nmap_timing="3", nmap_min_rate="250"))
        self.assertIn("--nmap-timing", nmap)
        self.assertIn("--nmap-min-rate", nmap)
        self.assertNotIn("--rate", nmap)
        self.assertNotIn("--rustscan-ulimit", nmap)
        auto = option_args(ScanOptions(engine="auto"))
        for flag in ("--rate", "--rustscan-ulimit", "--nmap-timing"):
            self.assertIn(flag, auto)

    def test_intel_flags_and_stealth_warm_arp(self):
        off = option_args(ScanOptions(intel=False))
        self.assertIn("--no-intel", off)
        self.assertNotIn("--httpx-timeout", off)
        self.assertNotIn("--httpx-rate-limit", off)
        httpx = option_args(ScanOptions(httpx_rate_limit="25", follow_redirects=True))
        self.assertIn("--httpx-rate-limit", httpx)
        self.assertIn("--httpx-follow-redirects", httpx)
        self.assertIn("--warm-arp", option_args(ScanOptions(warm_arp=True)))
        self.assertNotIn("--warm-arp", option_args(ScanOptions(warm_arp=False)))
        self.assertIn("--warm-arp", option_args(ScanOptions(warm_arp=False), stealth=True))

    def test_ports_and_numbers_are_validated_and_normalized(self):
        opts = validate_options(ScanOptions(ports=" 22, 80, 8000-8100 ", rate="0500",
                                            naabu_retries="0"))
        self.assertEqual(opts.ports, "22,80,8000-8100")
        self.assertEqual(opts.rate, "500")
        self.assertEqual(opts.naabu_retries, "0")
        empty = validate_options(ScanOptions(naabu_hard_timeout="", httpx_rate_limit="",
                                             rustscan_batch_size=""))
        self.assertEqual((empty.naabu_hard_timeout, empty.httpx_rate_limit, empty.rustscan_batch_size),
                         ("", "", ""))
        for value in ("0", "65536", "80,", "abc", "1-", "100-50", "80,,443"):
            with self.subTest(ports=value), self.assertRaises(ValueError):
                validate_options(ScanOptions(ports=value))
        for field, value in (("rate", "0"), ("naabu_timeout", "x"), ("httpx_timeout", "0"),
                             ("httpx_threads", "2000"), ("nmap_timing", "6"),
                             ("rustscan_ulimit", "5"), ("rustscan_scan_order", "fast"),
                             ("nmap_min_rate", "-1")):
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                validate_options(ScanOptions(**{field: value}))
        with self.assertRaises(ValueError):
            validate_options(ScanOptions(engine="masscan"))

    def test_engine_settings_are_visible_by_selection(self):
        self.assertEqual([heading for heading, _keys in sections_for("naabu")],
                         ["MOTOR", "NAABU", "HTTPX / WEB İSTİHBARATI", "DERİN TARAMA", "AĞ VE RAPORLAMA"])
        self.assertEqual([heading for heading, _keys in sections_for("rustscan")],
                         ["MOTOR", "RUSTSCAN", "HTTPX / WEB İSTİHBARATI", "DERİN TARAMA", "AĞ VE RAPORLAMA"])
        self.assertEqual([heading for heading, _keys in sections_for("nmap", intel=False)],
                         ["MOTOR", "NMAP", "HTTPX / WEB İSTİHBARATI", "DERİN TARAMA", "AĞ VE RAPORLAMA"])
        self.assertEqual(dict(sections_for("auto", intel=False))["HTTPX / WEB İSTİHBARATI"], ("intel",))
        self.assertEqual(dict(sections_for("nmap"))["NMAP"], ("nmap_timing", "nmap_min_rate"))
        self.assertEqual(dict(sections_for("naabu"))["DERİN TARAMA"],
                         ("speed_profile", "timeout_limits", "nse_profile", "os_detect"))
        self.assertEqual(dict(sections_for("naabu"))["MOTOR"],
                         ("engine", "port_mode", "warm_arp"))
        self.assertEqual(dict(sections_for("naabu", "custom"))["MOTOR"],
                         ("engine", "port_mode", "ports", "warm_arp"))
        self.assertEqual(set(ENGINES), {"auto", "naabu", "rustscan", "nmap"})

    def test_scanner_plan_uses_selected_engine_and_options(self):
        opts = ScanOptions(engine="nmap", ports="22,443", nmap_timing="2", nmap_min_rate="123",
                           intel=False, warm_arp=True)
        plan = scanner.scan_plan(scope("192.0.2.0/24"), options=opts)
        self.assertEqual(plan.engine, "nmap")
        self.assertEqual(plan.args[:2], ("192.0.2.0/24", "--save"))
        self.assertIn("--engine", plan.args)
        self.assertEqual(plan.args[plan.args.index("--engine") + 1], "nmap")
        self.assertEqual(plan.args[plan.args.index("--ports") + 1], "22,443")
        self.assertEqual(plan.args[plan.args.index("--nmap-timing") + 1], "2")
        self.assertEqual(plan.args[plan.args.index("--nmap-min-rate") + 1], "123")
        self.assertIn("--warm-arp", plan.args)
        self.assertIn("--no-intel", plan.args)
        self.assertNotIn("--rate", plan.args)
        self.assertNotIn("--rustscan-ulimit", plan.args)


class SettingsDialogTests(unittest.TestCase):
    @patch("avci.widgets.curses.has_colors", return_value=False)
    def test_engine_help_follows_selection_and_fits_minimum_width(self, _colors):
        screen = Mock()
        screen.getmaxyx.return_value = (21, 68)
        screen.get_wch.side_effect = [curses.KEY_RIGHT, "\r", " ", curses.KEY_LEFT, "\x1b"]
        painted, frames = {}, []
        screen.erase.side_effect = painted.clear
        screen.addstr.side_effect = lambda y, x, text, attr: painted.update({(y, x): text.strip()})

        def capture():
            row = next(y for (y, x), text in painted.items() if text == "Motor")
            frames.append((painted[row + 1, 4], painted[row + 2, 4]))
            self.assertEqual(painted[row + 3, 9], "Port modu")

        screen.refresh.side_effect = capture
        result = dialogs.scan_settings(screen, ScanOptions())
        self.assertEqual(result.engine, "rustscan")
        self.assertEqual(set(dialogs.ENGINE_HELP), set(ENGINES))
        sequence = (*ENGINES, "rustscan")
        self.assertEqual(len(frames), len(sequence))
        for engine, (normal, deep) in zip(sequence, frames):
            self.assertEqual(normal, "T    " + dialogs.ENGINE_HELP[engine][0])
            self.assertEqual(deep, "X    " + dialogs.ENGINE_HELP[engine][1])

    @patch("avci.widgets.curses.has_colors", return_value=False)
    def test_well_known_profile_fits_minimum_width(self, _colors):
        screen = Mock()
        screen.getmaxyx.return_value = (21, 68)
        screen.get_wch.return_value = "\x1b"
        result = dialogs.scan_settings(screen, ScanOptions(port_mode="well_known"))
        lines = [call.args[2] for call in screen.addstr.call_args_list]
        self.assertTrue(any("◀ 🧭 Well-known + yaygın ▶" in line for line in lines))
        self.assertTrue(any("1–1023 + 66 yüksek port  ·  Toplam 1.089 TCP portu" in line for line in lines))
        self.assertEqual(result.port_mode, "well_known")

    @patch("avci.widgets.curses.has_colors", return_value=False)
    def test_scope_labels_stay_visible_when_scrolling_at_minimum_size(self, _colors):
        screen = Mock()
        screen.getmaxyx.return_value = (21, 68)
        screen.get_wch.side_effect = ["\t"] * (len(FIELD_SPECS) - 1) + ["\x1b"]
        painted = {}
        seen = set()

        def check_frame():
            self.assertIn("T+X  Her ikisi", painted[1, 4])
            for (y, x), value in painted.items():
                if x != 9:
                    continue
                label = value.strip()
                shared_labels = (
                    "Alternatif kimlik eşleme", "Adayları göster", "Gerekçeleri raporla",
                    "Çalışma ortamı", "Onayları kalıcı sakla", "Onayları hatırla",
                    "Onay süresi (gün)", "Süresiz hatırla",
                    "Cihaz geçmişi takibi", "Ardışık kayıp eşiği", "Süre eşiği (saat)",
                    "Motor", "Port modu", "Portlar", "Naabu hızı (pk/sn)",
                    "Naabu timeout (ms)", "Naabu retry", "Naabu üst süre (sn)",
                    "RustScan süre (sn)", "RustScan ulimit", "RustScan batch",
                    "RustScan sırası", "Nmap zamanlaması", "Nmap min hız (pk/sn)",
                    "HTTPX istihbaratı", "HTTPX zaman aşımı (sn)", "HTTPX thread",
                    "HTTPX hız limiti", "Yönlendirme izle",
                )
                expected = ("X" if label in ("Tarama hız profili", "Zaman aşımı sınırı",
                                             "Nmap NSE profili",
                                             "İşletim sistemi tespiti") else
                            "T+X" if label in shared_labels else "T")
                if label == "Ağ ve rota bilgisi":
                    expected = "PTX"
                self.assertEqual(painted[y, 4].strip(), expected, label)
                seen.add(label)

        screen.erase.side_effect = painted.clear
        screen.addstr.side_effect = lambda y, x, text, attr: painted.update({(y, x): text})
        screen.refresh.side_effect = check_frame
        dialogs.scan_settings(screen, ScanOptions(port_mode="custom", ports="443"))
        self.assertEqual(seen, {spec[0] for spec in FIELD_SPECS.values()})

    def test_engine_can_be_changed_with_arrow_keys_and_saved_with_escape(self):
        screen = Mock()
        screen.getmaxyx.return_value = (30, 110)
        screen.get_wch.side_effect = [curses.KEY_RIGHT, "\x1b"]
        with patch("avci.widgets.curses.has_colors", return_value=False):
            result = dialogs.scan_settings(screen, ScanOptions())
        self.assertEqual(result.engine, "naabu")
        self.assertTrue(result.intel)

    def test_invalid_number_keeps_dialog_open_until_fixed(self):
        screen = Mock()
        screen.getmaxyx.return_value = (30, 110)
        # Focus starts on engine; Tab to ports, ARP and then Naabu rate.
        screen.get_wch.side_effect = ["\t", "\t", "\t", "\x15", "0", "\x1b",
                                      "\x7f", "5", "\x1b"]
        with patch("avci.widgets.curses.has_colors", return_value=False):
            result = dialogs.scan_settings(screen, ScanOptions(engine="naabu"))
        self.assertEqual(result.rate, "5")

    def test_port_mode_can_be_changed_in_settings_dialog(self):
        screen = Mock()
        screen.getmaxyx.return_value = (30, 110)
        screen.get_wch.side_effect = ["\t", curses.KEY_RIGHT, "\x1b"]
        with patch("avci.widgets.curses.has_colors", return_value=False):
            result = dialogs.scan_settings(screen, ScanOptions())
        self.assertEqual(result.port_mode, "top100")
        self.assertEqual(result.ports, "")

    def test_os_detection_is_an_off_by_default_deep_only_toggle(self):
        self.assertFalse(ScanOptions().os_detect)
        keys = [key for _heading, group in sections_for("auto", "custom", True) for key in group]
        screen = Mock()
        screen.getmaxyx.return_value = (30, 110)
        screen.get_wch.side_effect = ["\t"] * keys.index("os_detect") + [" ", "\x1b"]
        with patch("avci.widgets.curses.has_colors", return_value=False):
            result = dialogs.scan_settings(screen, ScanOptions(port_mode="custom", ports="443"))
        self.assertTrue(result.os_detect)

    def test_nse_profile_is_a_deep_only_choice(self):
        self.assertEqual(ScanOptions().nse_profile, "standard")
        self.assertEqual(validate_options(ScanOptions(nse_profile="full")).nse_profile, "full")
        with self.assertRaises(ValueError):
            validate_options(ScanOptions(nse_profile="malware"))
        keys = [key for _heading, group in sections_for("auto", "custom", True) for key in group]
        screen = Mock()
        screen.getmaxyx.return_value = (30, 110)
        screen.get_wch.side_effect = ["\t"] * keys.index("nse_profile") + [curses.KEY_RIGHT, "\x1b"]
        with patch("avci.widgets.curses.has_colors", return_value=False):
            result = dialogs.scan_settings(screen, ScanOptions(port_mode="custom", ports="443"))
        self.assertEqual(result.nse_profile, "discovery")

    def test_speed_profile_is_a_deep_only_choice(self):
        self.assertEqual(ScanOptions().speed_profile, "balanced")
        self.assertEqual(validate_options(ScanOptions(speed_profile="low_trace")).speed_profile,
                         "low_trace")
        with self.assertRaises(ValueError):
            validate_options(ScanOptions(speed_profile="loud"))
        keys = [key for _heading, group in sections_for("auto", "custom", True) for key in group]
        screen = Mock()
        screen.getmaxyx.return_value = (30, 110)
        screen.get_wch.side_effect = ["\t"] * keys.index("speed_profile") + [curses.KEY_RIGHT, "\x1b"]
        with patch("avci.widgets.curses.has_colors", return_value=False):
            result = dialogs.scan_settings(screen, ScanOptions(port_mode="custom", ports="443"))
        self.assertEqual(result.speed_profile, "aggressive")

    def test_timeout_limits_are_an_off_by_default_deep_only_toggle(self):
        self.assertFalse(ScanOptions().timeout_limits)
        keys = [key for _heading, group in sections_for("auto", "custom", True) for key in group]
        screen = Mock()
        screen.getmaxyx.return_value = (30, 110)
        screen.get_wch.side_effect = ["\t"] * keys.index("timeout_limits") + [" ", "\x1b"]
        with patch("avci.widgets.curses.has_colors", return_value=False):
            result = dialogs.scan_settings(screen, ScanOptions(port_mode="custom", ports="443"))
        self.assertTrue(result.timeout_limits)


if __name__ == "__main__":
    unittest.main()
