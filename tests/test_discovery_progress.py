from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from avci.deep_progress import DeepProgress
from avci.discovery_progress import counters, local_endpoint
from avci.progress import Panel
from avci.scanner import deep_plan


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.work = self.folder / "host-avcisi.12345678" / "deep.abc123"
        self.work.mkdir(parents=True)
        self.log = self.work / "naabu.log"
        self.raw = self.work / "ports.txt"
        self.events = self.work.parent / "panel.events"
        self.live = DeepProgress(self.folder, "192.0.2.0/24")

    def start(self, engine, now=0):
        with self.events.open("a") as stream:
            stream.write(f"discovery {engine} {self.work.name}\n")
        self.live.poll(now)
        return self.live.discovery

    def test_rustscan_only_counts_complete_distinct_pairs(self):
        self.raw.write_bytes(b"192.0.2.1:80\n192.0.2.1:80\n192.0.2.1:4")
        status = self.start("rustscan")
        self.assertIn("çifti · 1", self.live.rows(0)[2])
        with self.raw.open("ab") as stream:
            stream.write(b"43\nOpen 192.0.2.2:80\n999.0.1.2:5\n192.0.2.3:0\ninvalid\n")
        self.live.poll(1)
        self.assertEqual((len(status.hosts), len(status.pairs)), (2, 3))
        self.assertEqual(self.live.processed, 0)
        self.assertNotIn("%", "".join(self.live.rows(1)))
        self.assertNotIn("ETA", "".join(self.live.rows(1)))

    def test_no_estimate_without_recent_consistent_counters(self):
        status = self.start("naabu")
        self.assertIn("ETA —", status.rows(0, False)[2])
        status.sample(1, (100, 1000))
        self.assertIn("%10,0 · ETA —", status.rows(1, False)[2])
        status.sample(3, (300, 1000))
        self.assertIn("%30,0 · ETA ~00:07", status.rows(3, False)[2])
        self.assertIn("ETA —", status.rows(7, False)[2])
        status.sample(8, (1, 1000))
        status.sample(9, (2, 2000))
        self.assertIn("ETA —", status.rows(9, False)[2])
        status.sample(10, None)
        self.assertNotIn("%", status.rows(10, False)[2])
        status.sample(11, (9999, 10000))
        self.assertIn("%99,9", status.rows(11, True)[2])
        status.sample(12, (10000, 10000))
        self.assertIn("%100,0 · ETA 00:00", status.rows(12, True)[2])

    def test_only_announced_loopback_endpoint(self):
        for host in ("example.org", "127.0.0.1.example.org", "192.0.2.1", "user@localhost"):
            self.log.write_text(f"Metrics available at http://{host}:63888/metrics\n")
            self.assertIsNone(local_endpoint(self.work))
        self.log.write_text("[INF] Metrics available at http://localhost:64999/metrics\n")
        self.assertEqual(local_endpoint(self.work), ("127.0.0.1", 64999))

    @patch("avci.discovery_progress.HTTPConnection")
    def test_invalid_http_and_counters(self, connection):
        endpoint = ("127.0.0.1", 63888)
        response = connection.return_value.getresponse.return_value
        response.status = 302
        self.assertIsNone(counters(endpoint))
        response.status = 200
        for body in (b"invalid", b"[]", b'{"total":0,"packets":0}',
                     b'{"total":12,"packets":13}', b'{"total":12,"packets":true}'):
            response.read.return_value = body
            self.assertIsNone(counters(endpoint))
        connection.return_value.close.assert_called()

    @patch("avci.discovery_progress.HTTPConnection")
    def test_poll_and_transition(self, connection):
        response = connection.return_value.getresponse.return_value
        response.status = 200
        response.read.return_value = b'{"packets":45,"total":90,"hosts":3,"ports":30}'
        self.log.write_text("[INF] Metrics available at http://127.0.0.1:63888/metrics\n")
        status = self.start("naabu")
        status.worker.join(1)
        self.live.poll(.1)
        self.assertIn("%50,0", self.live.rows(.1)[2])
        connection.return_value.request.assert_called_once_with("GET", "/metrics")
        self.raw.write_text("192.0.2.1:80\n")
        self.start("rustscan", 1)
        self.assertNotIn("%", self.live.rows(1)[2])
        (self.work / "hosts.tsv").write_text("192.0.2.1\t80\n")
        with self.events.open("a") as stream:
            stream.write("queue deep.abc123\n")
        self.live.poll(2)
        self.assertIsNone(self.live.discovery)
        self.assertIn("Toplam 1", self.live.rows(2)[0])
        self.assertIn("Analiz ETA", self.live.rows(2)[2])

    @patch("avci.widgets.curses.has_colors", return_value=False)
    def test_layout(self, colors):
        plan = replace(deep_plan("192.0.2.0/24"), progress_dir=str(self.folder))
        panel = Panel(0, plan)
        panel.analysis = self.live
        self.raw.write_text("192.0.2.1:80\n")
        for engine in ("naabu", "rustscan"):
            status = self.start(engine)
            if engine == "naabu":
                status.sample(0, (0, 100))
                status.sample(2, (20, 100))
            for size in ((9, 35), (21, 68), (24, 120)):
                screen = Mock()
                screen.getmaxyx.return_value = size
                screen.getch.return_value = -1
                with patch("avci.progress.time.monotonic", return_value=2):
                    panel.scan(screen, "", None)
                view = "\n".join(c.args[2] for c in screen.addstr.call_args_list)
                self.assertIn("Ön keşif · " + engine, view)
                self.assertIn("Esc", view)
                self.assertIn("%20,0 · ETA ~00:08" if engine == "naabu" else "IP–port çifti · 1", view)
