from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
from dataclasses import replace

from avci.deep_progress import DeepProgress
from avci.progress import Panel
from avci.scanner import deep_plan

UP = '<host><status state="up"/><address addrtype="ipv4" addr="192.0.2.1"/></host>'
TIMEOUT = '<host timedout="true"><status state="down"/></host>'


class LiveTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.root = self.folder / "host-avcisi.ABC12345"
        self.root.mkdir()
        self.events = self.root / "panel.events"
        self.live = DeepProgress(self.folder, "192.0.2.0/24")

    def queue(self):
        work = self.root / 'deep.a12345'
        work.mkdir()
        (work / 'hosts.tsv').write_text(''.join(f'192.0.2.{i}\t80\n' for i in range(1, 6)))
        for i, value in enumerate((UP, TIMEOUT, '<bad'), 1):
            (work / f'192.0.2.{i}.xml').write_text('<nmaprun>' + value + '</nmaprun>')
        self.events.write_text('discovery\nqueue deep.a12345\n')
        self.live.poll(0)

    def test_queue_eta_and_transition(self):
        self.queue()
        self.assertEqual(self.live.total, 5)
        with self.events.open('a') as file:
            for i in range(1, 4):
                file.write(f'result 192.0.2.{i}.xml\n')
                file.flush()
                self.live.poll(i * 10)
                if i < 3:
                    self.assertIn('hesaplanıyor', self.live.rows(i * 10)[2])
            self.assertEqual((self.live.complete, self.live.timeout, self.live.unknown), (1, 1, 1))
            self.assertIn('Kalan 2', self.live.rows(30)[0])
            self.assertIn('%60 · Analiz ETA ~00:20', self.live.rows(30)[2])
            self.assertIn('~00:15', self.live.rows(35)[2])
            file.write('failed\nfailed\nanalyzed\nweb\n')
        self.live.poll(40)
        self.assertEqual(self.live.phase, 'web')
        self.assertEqual(self.live.unknown, 3)
        self.assertIn('Kalan 0', self.live.rows(40)[0])
        self.assertNotIn('%', self.live.rows(40)[2])

    def test_incremental_batch_and_fallback(self):
        self.events.write_text('discovery\nbatch sh_deep.abc123\n')
        xml = self.root / 'sh_deep.abc123'
        xml.write_text('<nmaprun>' + UP + '<host time')
        self.live.poll(1)
        self.assertIn('Toplam ? · Tamamlanan 1 · Kalan ?', self.live.rows(1)[0])
        with xml.open('a') as file:
            file.write('dout="1"/><host><status state="down"/></host></nmaprun>')
        self.live.poll(2)
        self.live.poll(3)
        self.assertEqual((self.live.complete, self.live.timeout), (1, 1))
        self.assertEqual(self.live.processed, 2)
        self.assertIn('256 hedef adres', self.live.rows(3)[2])

    def batch_sample(self, text, now=1):
        self.events.write_text("batch sh_deep.abc123\n")
        with (self.root / "sh_deep.abc123").open("a") as xml:
            xml.write(text)
        self.live.poll(now)

    def test_task_updates_preserve_counts_and_reset_on_transition(self):
        self.batch_sample('<nmaprun>' + UP + TIMEOUT + '<taskbegin task="Service Scan"/>'
                          '<taskprogress task="Service Scan" percent="45.')
        self.assertEqual(self.live.task.percent, "—")
        self.batch_sample('12" remaining="3670" etc="1700000000"/>', 2)
        task = self.live.task
        self.assertEqual(task.percent, "%45,12")
        self.assertEqual(task.remaining, "1:01:10")
        self.assertEqual(task.finish, datetime.fromtimestamp(1700000000).strftime("%H:%M:%S"))
        self.batch_sample('<taskprogress task="Service Scan" percent="55"/>', 3)
        self.assertEqual(self.live.task.remaining, "—")
        self.assertEqual(self.live.task.finish, "—")
        self.batch_sample('<taskbegin task="NSE"/><taskend task="Service Scan"/>', 4)
        self.assertEqual(self.live.task.name, "NSE")
        self.assertEqual(self.live.task.percent, "—")
        self.batch_sample('<taskend task="NSE"/>', 5)
        self.assertIsNone(self.live.task)
        self.assertEqual((self.live.complete, self.live.timeout), (1, 1))

    def test_invalid_sample_and_late_xml(self):
        self.batch_sample('<nmaprun><taskprogress task="Service Scan" percent="101" '
                          'remaining="-1" etc="invalid"/>')
        task = self.live.task
        self.assertEqual((task.percent, task.remaining, task.finish), ("—", "—", "—"))
        with self.events.open("a") as journal:
            journal.write("analyzed\nweb\n")
        with (self.root / "sh_deep.abc123").open("a") as xml:
            xml.write('<taskprogress task="NSE" percent="42"/>' + UP)
        self.live.poll(2)
        self.assertIsNone(self.live.task)
        self.assertEqual(self.live.phase, "web")
        self.assertEqual(self.live.complete, 1)

    @patch("avci.widgets.curses.has_colors", return_value=False)
    def test_task_layout(self, colors):
        self.batch_sample('<nmaprun>' + UP + '<taskprogress task="Service Scan" '
                          'percent="67.42" remaining="131" etc="1700000000"/>')
        plan = replace(deep_plan("192.0.2.0/24"), progress_dir=str(self.folder))
        panel = Panel(0, plan)
        for size in ((9, 35), (21, 68), (24, 120)):
            screen = Mock()
            screen.getmaxyx.return_value = size
            screen.getch.return_value = -1
            panel.scan(screen, "", None)
            view = "\n".join(c.args[2] for c in screen.addstr.call_args_list)
            for text in ("Service Scan", "%67,42", "02:11", self.live.task.finish,
                         "Zaman aşımı 0", "Kalan ?", "Esc"):
                self.assertIn(text, view)
        self.batch_sample("</nmaprun>")
        self.assertIsNone(self.live.task)

    def test_missing_result_is_not_timeout(self):
        self.events.write_text('batch sh_deep.abc123\n')
        (self.root / 'sh_deep.abc123').write_text('<nmaprun/>')
        live = DeepProgress(self.folder, '192.0.2.1')
        live.poll(0)
        self.assertEqual((live.total, live.complete, live.timeout, live.unknown), (1, 0, 0, 1))

    @patch('avci.widgets.curses.has_colors', return_value=False)
    def test_layout(self, colors):
        self.queue()
        plan = replace(deep_plan('192.0.2.0/24'), progress_dir=str(self.folder))
        panel = Panel(0, plan)
        for size in ((21, 68), (24, 120), (9, 35)):
            screen = Mock()
            screen.getmaxyx.return_value = size
            screen.getch.return_value = -1
            panel.scan(screen, '', None)
            view = '\n'.join(c.args[2] for c in screen.addstr.call_args_list)
            for text in ('Kalan 5', 'Zaman aşımı 0', 'Analiz ETA', 'Esc', 'Seçilen motor'):
                self.assertIn(text, view)
