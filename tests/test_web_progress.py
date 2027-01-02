"""Replay HTTPX output without contacting any site."""
from dataclasses import replace
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from avci import scanner, web
from avci.progress import Panel
from avci.web_progress import ScanJournal


class WebProgressTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.root = self.folder / "host-avcisi.abcdefgh"
        self.root.mkdir()
        self.events = self.root / "panel.events"
        self.stats = self.root / "httpx.stats"
        self.urls = [f"https://192.0.2.{i}:443" for i in range(1, 5)]
        self.journal = ScanJournal(self.folder)
        self.start()

    def start(self, deep=False):
        prefix = "sh_deep_" if deep else "sh_"
        urls = self.root / (prefix + "urls.abC123")
        self.output = self.root / (prefix + "httpxjson.zz9ABC")
        urls.write_text("\n".join(self.urls + [self.urls[0]]) + "\n")
        self.output.write_text("")
        self.events.write_text(f"web {urls.name} {self.output.name}\n")
        self.journal.poll(0)

    def append(self, path, text):
        with path.open("a") as stream:
            stream.write(text)

    def row(self, index, **fields):
        self.append(self.output, json.dumps(dict(input=self.urls[index], **fields)) + "\n")

    def test_dispatch_is_not_completion(self):
        self.stats.write_text("[00:00:01] | RPS: 2 | Requests: 11 | Hosts: 4/4 (100%)\n")
        self.journal.poll(1)
        stage = self.journal.web
        self.assertEqual((stage.dispatched, stage.completed, stage.total), (4, 0, 4))
        self.assertIn("Kalan 4", stage.rows(1, False)[1])
        self.assertIn("ETA —", stage.rows(1, False)[3])
        self.row(0, status_code=404, url="https://example.invalid")
        self.row(0, status_code=200)
        self.row(1, failed=True, error="timeout")
        self.journal.poll(2)
        self.assertEqual((stage.completed, len(stage.responses), len(stage.errors)), (2, 1, 1))
        self.assertIn("%50,0 · HTTPX ETA ~00:02", stage.rows(2, False)[3])
        self.row(1, status_code=500)
        self.row(2, failed=True)
        self.row(3, status_code=204)
        self.journal.poll(3)
        self.assertEqual((stage.completed, len(stage.responses), len(stage.errors)), (4, 3, 1))
        self.assertIn("%100,0 · HTTPX ETA 00:00", stage.rows(3, False)[3])

    def test_partial_unknown_and_stale_counts(self):
        self.stats.write_text("Hosts: 5/5\nHosts: 1/4")
        self.output.write_text('not JSON\n{"input":"other","status_code":200}\n'
                               '{"url":"https://192.0.2.1/","status_code":20')
        self.journal.poll(1)
        stage = self.journal.web
        self.assertIsNone(stage.dispatched)
        self.assertEqual(stage.completed, 0)
        self.append(self.stats, " (25%)\n")
        self.append(self.output, '0}\n')
        self.row(1, error="DNS")
        self.row(2, status_code=0)
        self.journal.poll(2)
        self.assertIn("İşleme alınan ≥2", stage.rows(2, False)[0])
        self.assertEqual(stage.completed, 2)
        self.assertIn("ETA —", stage.rows(9, False)[3])
        self.append(self.events, "web_done 1\n")
        self.journal.poll(10)
        self.assertIsNone(self.journal.web)
        self.assertIn("2/4 URL", self.journal.web_summary)
        self.assertIn("Kesildi", self.journal.web_summary)

    def test_failed_records_are_not_web_services(self):
        self.row(0, failed=True, error="timeout")
        self.row(1, status_code=500)
        self.row(2, failed=True)
        out = io.StringIO()
        web.write_summary(io.StringIO(self.output.read_text()), out)
        self.assertIn("192.0.2.2", out.getvalue())
        self.assertNotIn("192.0.2.1", out.getvalue())
        self.assertNotIn("192.0.2.3", out.getvalue())

    @patch("avci.widgets.curses.has_colors", return_value=False)
    def test_three_modes_and_resize(self, _):
        for plan in (scanner.scan_plan("192.0.2.0/24"), scanner.scan_plan("192.0.2.0/24", True),
                     scanner.deep_plan("192.0.2.0/24")):
            self.start(plan.deep)
            self.stats.write_text("Hosts: 3/4 (75%)\n")
            panel = Panel(0, replace(plan, progress_dir=str(self.folder)))
            screen = Mock()
            screen.getch.return_value = -1
            screen.getmaxyx.return_value = (24, 120)
            with patch("avci.progress.time.monotonic", return_value=0):
                panel.scan(screen, "", None)
            self.row(0, status_code=200)
            self.row(1, failed=True)
            for size in ((9, 35), (21, 68), (24, 120)):
                screen.getmaxyx.return_value = size
                screen.addstr.reset_mock()
                with patch("avci.progress.time.monotonic", return_value=2):
                    panel.scan(screen, "", None)
                view = "\n".join(c.args[2] for c in screen.addstr.call_args_list)
                for label in ("HTTPX", "URL 4", "Kalan 2", "Hata 1", "%50,0", "~00:02", "Esc"):
                    self.assertIn(label, view)
            self.append(self.events, "web_done 0\nreport\n")
            panel.update("", 3)
            self.assertIsNone(panel.journal.web)
            self.assertTrue(any("2/4 URL" in line for line in panel.events))
