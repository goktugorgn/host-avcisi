import subprocess
import unittest
from unittest.mock import Mock, patch

from avci import scanner, progress
from avci.options import ScanOptions
from avci.widgets import width


class PanelTests(unittest.TestCase):
    def setUp(self):
        colors = patch("avci.widgets.curses.has_colors", return_value=False)
        colors.start()
        self.addCleanup(colors.stop)
        self.screen = Mock()
        self.screen.getmaxyx.return_value = (24, 120)
        self.screen.getch.return_value = -1

    def rendered(self):
        rows, cols = self.screen.getmaxyx()
        lines = []
        for call in self.screen.addstr.call_args_list:
            y, x, text, _ = call.args
            self.assertTrue(0 <= y < rows)
            self.assertLessEqual(x + width(text), cols)
            lines.append(text)
        self.screen.addstr.reset_mock()
        return "\n".join(lines)

    @patch("avci.progress.subprocess.check_output")
    def test_process_tree(self, ps):
        ps.return_value = "17 12 /bin/bash\n12 1 sudo\n84 17 /opt/bin/nmap\n35 1 naabu\n"
        self.assertEqual(progress.observed_tools(12), "nmap")
        self.assertEqual(progress.observed_tools(84), "")
        ps.side_effect = subprocess.TimeoutExpired("ps", .2)
        self.assertIsNone(progress.observed_tools(12))

    @patch("avci.progress.observed_tools", side_effect=["naabu", "nmap", "", None])
    def test_deep_live_changes(self, sample):
        plan = scanner.deep_plan("192.0.2.1", options=ScanOptions(os_detect=True))
        panel = progress.Panel(0, plan)
        panel.attach(42)
        for now, expected in [(0, "naabu"), (.2, "naabu"), (1, "nmap"),
                              (2, "Motor doğrulanamadı"), (3, "Süreç bilgisi alınamadı")]:
            with patch("avci.progress.time.monotonic", return_value=now):
                panel.scan(self.screen, "__HOST_AVCISI_DEEP_JSON__\nsecret", None)
            view = self.rendered()
            self.assertIn("Çalışan · " + expected, view)
            self.assertIn("Seçilen motor · auto", view)
            self.assertIn("OS · açık", view)
            self.assertNotIn("secret", view)
        self.assertEqual(sample.call_count, 4)

    def test_resize_and_cancel(self):
        plan = scanner.scan_plan("192.0.2.1", True, ScanOptions(port_mode="custom", ports="80,80-82"))
        panel = progress.Panel(0, plan)
        for size in [(21, 68), (9, 35), (20, 120)]:
            self.screen.getmaxyx.return_value = size
            panel.scan(self.screen, "[3/6] 50%", None)
            view = self.rendered()
            for value in ("Esc", "Seçilen motor", "Çalışan", "Aşama 3/6"):
                self.assertIn(value, view)
            self.assertNotIn("50%", view)
            self.assertNotIn("NSE", view)
        self.assertIn("3 TCP", view)
        self.assertIn("ARP ısıtma · açık", view)
        self.screen.getch.return_value = 27
        self.assertFalse(panel.scan(self.screen, "", None))

    def test_normal_controls(self):
        panel = progress.Panel(0, scanner.scan_plan("192.0.2.1"), verbose=False)
        self.screen.getch.side_effect = [ord("d"), ord("L"), ord("h"), ord("q")]
        for expected in ["Seçilen motor", "Portlar", "SON OLAYLAR", "Yardım · Q/Esc"]:
            running = panel.scan(self.screen, "[1/6]", Mock(brief="en0"))
            view = self.rendered()
            self.assertIn(expected, view)
            self.assertIn("en0", view)
        self.assertFalse(running)

    def test_ping(self):
        panel = progress.Panel(0)
        panel.ping(self.screen, "192.0.2.0/30", "en0", 2,
                   [Mock(ip="192.0.2.1", labels=progress.reachability.REPLIED)], None)
        view = self.rendered()
        self.assertIn("1/2 adres", view)
        self.assertIn("1 yanıt", view)
        self.assertNotIn("Portlar", view)
