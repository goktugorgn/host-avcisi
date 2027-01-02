from dataclasses import replace
from ipaddress import IPv4Address as IP
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from avci import approvals, bridge, dialogs, integration, preferences, reports, scanner
from avci.metrics import ScanMetrics
from avci.model import scope
from avci.coverage import Inventory, PortScope
from avci.integrity import Integrity
from avci.model import Device, compare, history_changes
from avci.options import ScanOptions, validate_options
from avci.suggestions import propose
from avci.timeline import Timeline
from avci.tui import App
from tests.environment import isolated_env


class ApprovalTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.settings = self.root / "config" / "settings.json"
        self.db = self.settings.with_name("identity.db")
        self.opts = ScanOptions(workspace="Merkez")
        preferences.save(self.settings, self.opts)
        self.old = Device(IP("192.0.2.1"), name="node.company", tls="node.company", ports=(80, 443))
        self.new = replace(self.old, ip=IP("192.0.2.2"))
        self.next = replace(self.new, ip=IP("192.0.2.3"))
        self.now = int(time.time()) - 300
        first = self.rows(self.old)
        previous = Timeline.advance(None, first, self.now, self.opts)
        hint = propose(first, self.rows(self.new))[self.new.ip]
        second = self.rows(replace(self.new, suggestion=hint))
        second.timeline = Timeline.advance(previous, second, self.now + 60, self.opts)
        self.path = reports.save(self.root, "CSV", second)

    def rows(self, *items):
        return Inventory(items, PortScope("custom", "80,443"),
                         integrity=replace(Integrity.finished("192.0.2.0/24"), workspace=self.opts.workspace))

    def approve(self, choice=1):
        app = App(self.path, settings_path=self.settings)
        app.screen = Mock()
        app.switch(2)
        with patch("avci.tui.dialogs.choose", return_value=choice):
            app.handle("j")
        return app

    def fresh(self, *devices, delta=120):
        rows = self.rows(*devices)
        history = Timeline.advance(None, rows, self.now + delta, self.opts)
        rows.timeline = approvals.recall(self.db, self.opts, rows, history)
        return rows

    def test_restart_recall_and_formats(self):
        app = self.approve()
        self.assertEqual(app.devices[0].identity_source, approvals.APPROVED, app.message)
        self.assertEqual(self.db.stat().st_mode & 0o777, 0o600)
        reopened = App(settings_path=self.settings)
        rows = self.rows(self.next)
        rows.timeline = integration.capture_history(rows, reopened.options, self.root, approval_file=reopened.approval_file)
        self.assertEqual(rows[0].identity_source, approvals.RECALLED)
        self.assertEqual(rows[0].identity_id, app.devices[0].identity_id)
        self.assertEqual(rows.timeline.entries[self.next.ip].seen, 3)
        self.assertEqual(rows[0].previous_ip, self.new.ip)
        for fmt in ("CSV", "JSON", "HTML"):
            path = reports.save(self.root, fmt, rows)
            self.assertIn(approvals.RECALLED, path.read_text())
            if fmt != "HTML":
                restored = reports.load(path)
                self.assertEqual(restored[0].identity_id, rows[0].identity_id)
                self.assertEqual(restored.integrity.workspace, "Merkez")
        self.assertEqual(approvals.unpack(approvals.records(self.db, "Merkez")[0])[1].seen, 3)

    def test_cancel_session_and_disabled(self):
        self.approve(0)
        self.assertFalse(self.db.exists())
        preferences.save(self.settings, replace(self.opts, save_approvals=False))
        self.approve()
        self.assertFalse(self.db.exists())
        preferences.save(self.settings, self.opts)
        self.approve()
        self.opts = replace(self.opts, recall_approvals=False)
        self.assertFalse(self.fresh(self.next)[0].identity_source)

    def test_workspace_isolation(self):
        self.approve()
        a = self.rows(self.old)
        self.opts = replace(self.opts, workspace="Şube")
        b = self.fresh(self.next)
        self.assertFalse(b[0].identity_source)
        self.assertFalse(approvals.records(self.db, "Şube"))
        self.assertFalse(propose(a, b))
        with self.assertRaises(ValueError):
            compare(a, b)
        preferences.save(self.settings, self.opts)
        self.approve()
        self.assertFalse(approvals.records(self.db, "Şube"))
        self.assertEqual(len(approvals.records(self.db, "Merkez")), 1)

    def test_conflict_stays_pending_until_fresh_consent(self):
        self.approve()
        changed = replace(self.next, tls="changed.company")
        rows = self.fresh(changed)
        self.assertEqual(rows[0].identity_source, approvals.REVIEW)
        self.assertEqual(rows.timeline.entries[changed.ip].seen, 1)
        self.assertEqual(history_changes(rows)[0].status, approvals.REVIEW)
        self.assertEqual(self.fresh(self.next, delta=130)[0].identity_source, approvals.REVIEW)
        app = App(reports.save(self.root, "CSV", rows), settings_path=self.settings)
        app.screen = Mock()
        app.switch(2)
        for choice in (0, 1):
            with patch("avci.tui.dialogs.details"), patch("avci.tui.dialogs.choose", return_value=choice):
                app.handle("j")
            self.assertEqual(app.devices[0].identity_source, approvals.APPROVED if choice else approvals.REVIEW)
        self.assertEqual(self.fresh(changed, delta=180)[0].identity_source, approvals.RECALLED)

    def test_conflict_never_inherits_ip_history(self):
        approved = self.approve()
        changed = self.rows(replace(self.new, name="other.example", tls="other.example"))
        current = Timeline.advance(approved.devices.timeline, changed, self.now + 100, self.opts)
        self.assertEqual(current.entries[self.new.ip].seen, 3)
        isolated = approvals.recall(self.db, self.opts, changed, current)
        self.assertEqual(isolated.entries[self.new.ip].seen, 1)
        self.assertEqual(changed[0].identity_source, approvals.REVIEW)
        self.assertEqual(approvals.unpack(approvals.records(self.db, "Merkez")[0])[1].seen, 2)

    def test_multiple_candidates_never_join(self):
        self.approve()
        rows = self.fresh(self.next, replace(self.next, ip=IP("192.0.2.4")))
        self.assertTrue(all(d.identity_source == approvals.REVIEW and not d.identity_id for d in rows))
        self.assertTrue(all(e.seen == 1 for e in rows.timeline.entries.values()))

    def test_expiry_renew_and_delete_from_menu(self):
        app = self.approve()
        with patch("avci.approvals.time.time", return_value=time.time() + 91 * 86400):
            self.assertEqual(self.fresh(self.next)[0].identity_source, approvals.REVIEW)
        app.options = replace(self.opts, permanent_approvals=True)
        for key, choice in (("y", 1), ("d", 0), ("d", 1)):
            with patch("avci.tui.dialogs.identities", side_effect=[(0, key), None]), \
                 patch("avci.tui.dialogs.choose", return_value=choice):
                app.handle("c")
            records = approvals.records(self.db, self.opts.workspace)
            if key == "d" and choice:
                self.assertFalse(records)
            else:
                self.assertIsNone(records[0]["expires"])
        self.assertFalse(self.fresh(self.next)[0].identity_source)

    def test_report_picker_filters_and_legacy_default(self):
        first = reports.save(self.root, "CSV", self.rows(self.old), script=True)
        self.opts = replace(self.opts, workspace="İkinci kurum")
        second = reports.save(self.root, "CSV", self.rows(self.new), script=True)
        legacy = self.root / "host-avcisi-01-01-2023-10-30.csv"
        legacy.write_text("IP\n192.0.2.1\n")
        self.assertEqual(integration.history(self.root, workspace="Merkez"), [first])
        self.assertEqual(integration.history(self.root, workspace="İkinci kurum"), [second])
        self.assertEqual(integration.history(self.root, workspace="Varsayılan"), [legacy])

    @patch("avci.widgets.curses.has_colors", return_value=False)
    def test_management_keyboard(self, _colors):
        screen = Mock()
        screen.getmaxyx.return_value = (21, 68)
        for key, action in (("D", "d"), ("y", "y"), ("\n", "detail")):
            screen.get_wch.side_effect = [key]
            self.assertEqual(dialogs.identities(screen, "Merkez", ["Cihaz"]), (0, action))
        screen.get_wch.side_effect = ["d", "\x1b"]
        self.assertIsNone(dialogs.identities(screen, "Merkez", []))

    def test_normal_automatic_report_reuses_approval(self):
        app = self.approve()
        plan = scanner.scan_plan(scope("192.0.2.0/24"), options=self.opts)
        env = {"HOST_AVCISI_HISTORY_POLICY": plan.history_policy,
               "HOST_AVCISI_REPORT_TARGET": plan.target, "HOST_AVCISI_REPORT_LOW": "0"}
        data = "".join(field + "\0" for field in reports.cells(self.next)).encode()
        with isolated_env(self.root, **env), patch("avci.preferences.settings_path", return_value=self.settings), \
                patch("avci.integration.default_folder", return_value=self.root), patch("builtins.print"):
            bridge.finish(data, True, port_scope=self.rows().port_scope, metrics=ScanMetrics(50))
        saved, = integration.history(self.root, workspace="Merkez")
        current = reports.load(saved)
        self.assertEqual(current[0].identity_source, approvals.RECALLED)
        self.assertEqual(current[0].identity_id, app.devices[0].identity_id)
        self.assertEqual(current.timeline.entries[self.next.ip].seen, 3)
        self.assertEqual([change.status for change in compare(reports.load(self.path), current)], ["IP değişti"])

    def test_invalid_preferences(self):
        for opts in (replace(self.opts, workspace=" "), replace(self.opts, approval_days="0")):
            with self.assertRaises(ValueError):
                validate_options(opts)
