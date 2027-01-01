from dataclasses import replace
from ipaddress import IPv4Address as IP
import json
from pathlib import Path
import tempfile
import unittest

from avci import reports
from avci.coverage import Inventory, PortScope
from avci.identity import AMBIGUOUS, MOVED, REPLACED, mac_key
from avci.integrity import Integrity
from avci.model import Device, compare, history_changes, select, scope
from avci.options import ScanOptions
from avci.timeline import Timeline
from avci.tui import App, _display_change


class IdentityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.a = Device(IP("192.0.2.10"), mac="02:AB:00:00:00:01", ports=(80,))
        self.b = Device(IP("192.0.2.20"), mac="02:AB:00:00:00:02", ports=(443,))
        self.moved = replace(self.a, ip=self.b.ip, mac="02-ab-00-00-00-01")

    def step(self, previous, *devices):
        rows = Inventory(devices, PortScope("custom", "80,443"), integrity=Integrity.finished("192.0.2.0/24"))
        earlier = previous.timeline if previous is not None else None
        rows.timeline = Timeline.advance(earlier, rows, earlier.at + 60 if earlier else 1000, ScanOptions())
        return rows

    def test_move_is_one_change_and_keeps_port_notes_and_history(self):
        first = self.step(None, self.a)
        second = self.step(first, replace(self.moved, ports=(443,)))
        self.assertEqual(set(second.timeline.entries), {self.b.ip})
        change, = compare(first, second)
        self.assertEqual(change.status, MOVED)
        self.assertEqual(change.ip, self.b.ip)
        self.assertEqual(_display_change(change, False), "192.0.2.10 → 192.0.2.20")
        self.assertEqual(len(change.port_notes), 2)
        self.assertEqual((change.history.first, change.history.seen), (1000, 2))
        self.assertEqual(change.history.ip_history, ((1000, "192.0.2.10"), (1060, "192.0.2.20")))
        again = self.step(second, second[0])
        self.assertEqual(history_changes(again), [])
        self.assertEqual(compare(second, again), [])
        third = self.step(again, self.a)
        self.assertEqual(len(third.timeline.entries[self.a.ip].ip_history), 3)

    def test_dhcp_swap_and_immediate_reuse(self):
        first = self.step(None, self.a, self.b)
        second = self.step(first, replace(self.b, ip=self.a.ip), self.moved)
        self.assertEqual([c.status for c in compare(first, second)], [MOVED, MOVED])
        self.assertEqual(second.timeline.entries[self.a.ip].previous_ip, self.b.ip)
        self.assertEqual(second.timeline.entries[self.b.ip].previous_ip, self.a.ip)
        other = replace(self.b, ip=self.a.ip)
        self.assertEqual([c.status for c in compare([self.a], [other, self.moved])], ["Eklendi", MOVED])
        change, = compare([self.a], [other])
        self.assertEqual(change.status, REPLACED)
        self.assertFalse(change.port_notes)

    def test_reuse_before_return_and_legacy_snapshot(self):
        first = self.step(None, self.a)
        record = first.timeline.record()
        del record["entries"][str(self.a.ip)]["ip_history"]
        first.timeline = Timeline.read(record)
        other = replace(self.b, ip=self.a.ip)
        second = self.step(first, other)
        self.assertEqual(second.timeline.entries[self.a.ip].seen, 1)
        saved = reports.save(self.folder, "CSV", second)
        third = self.step(reports.load(saved), other, self.moved)
        entry = third.timeline.entries[self.moved.ip]
        self.assertEqual((entry.seen, entry.first, entry.previous_ip), (2, 1000, self.a.ip))
        self.assertTrue(entry.returned)
        self.assertEqual(third.timeline.displaced, {})

    def test_return_after_gap_shows_address_change_instead_of_new_device(self):
        absent = self.step(self.step(None, self.a))
        returned = self.step(absent, self.moved)
        event, = compare(absent, returned)
        self.assertEqual(event.status, MOVED)
        self.assertTrue(event.address_only)
        self.assertTrue(event.history.returned)
        self.assertEqual(event.old.ip, self.a.ip)
        self.assertEqual(event.new.ip, self.moved.ip)

    def test_no_cross_ip_inference_without_unique_mac(self):
        for placeholder in ("", "-", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "01:80:c2:00:00:00"):
            self.assertFalse(mac_key(placeholder))
            self.assertEqual(len(compare([replace(self.a, mac=placeholder)], [replace(self.b, mac=placeholder)])), 2)
        self.assertEqual(mac_key("2:AB:0:0:0:1"), mac_key("02ab.0000.0001"))
        first = self.step(None, self.a)
        unknown = self.step(first, replace(self.a, mac=""))
        self.assertEqual(unknown.timeline.entries[self.a.ip].seen, 2)
        duplicate = self.step(first, self.a, self.moved)
        self.assertEqual(duplicate.timeline.entries[self.b.ip].seen, 1)
        self.assertTrue(all(c.status == AMBIGUOUS for c in history_changes(duplicate)))
        self.assertNotIn(MOVED, [c.status for c in compare(duplicate, [replace(self.a, ip=IP("192.0.2.90"))])])

    def test_round_trip_and_export_filters(self):
        rows = self.step(self.step(None, self.a), self.moved)
        for fmt in ("CSV", "JSON", "HTML"):
            path = reports.save(self.folder, fmt, rows)
            text = path.read_text()
            for field in ("IP değişti", str(self.a.ip), str(self.b.ip)):
                self.assertIn(field, text)
            if fmt != "HTML":
                reopened = App(path)
                self.assertEqual(reopened.devices.timeline, rows.timeline)
                self.assertEqual(reopened.changes[0].status, MOVED)
                self.assertEqual(reopened.changes[0].old.ip, self.a.ip)
            subset = select(rows, scope(str(self.b.ip)))
            self.assertNotIn(str(self.a.ip), reports.save(self.folder, fmt, subset).read_text())

    def test_manual_legacy_comparison_exports_move(self):
        old = reports.save(self.folder, "CSV", [self.a])
        new = reports.save(self.folder, "JSON", [self.moved])
        app = App(new)
        app.open_file(old, reference=True)
        self.assertEqual([c.status for c in app.changes], [MOVED])
        for fmt in ("CSV", "JSON"):
            saved = reports.save(self.folder, fmt, app.export_inventory(app.rows))
            self.assertEqual(App(saved).changes[0].old.ip, self.a.ip)
        html = reports.save(self.folder, "HTML", app.rows).read_text()
        self.assertIn("192.0.2.10 → 192.0.2.20", html)

    def test_invalid_ip_history_is_rejected(self):
        record = self.step(None, self.a).timeline.record()
        record["entries"][str(self.a.ip)]["ip_history"] = [[1000, "not-an-ip"]]
        with self.assertRaises(ValueError):
            Timeline.read(json.loads(json.dumps(record)))
