import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from avci import bridge, integration, reports
from tests.environment import isolated_env


class ScriptBridgeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)

    def test_ui_entry_point_from_other_directory(self):
        process = subprocess.run([str(integration.SCRIPT), "--ui", "--version"],
                                 cwd=self.folder, capture_output=True, text=True, check=True)
        self.assertTrue(process.stdout.startswith("hostavcisi "))

    def test_default_reports_and_legacy_history(self):
        desktop = self.folder / "Desktop"
        desktop.mkdir()
        old = reports.save(desktop, "CSV", [], script=True)
        os.utime(old, (1, 1))
        with isolated_env(self.folder):
            root = integration.default_folder()
            self.assertEqual(root, self.folder / "Documents" / "host_avcisi")
            manual = integration.export_csv(root, [])
            self.assertEqual(manual.parent, root)
            self.assertEqual(root.stat().st_mode & 0o077, 0)
            for fmt in ("JSON", "HTML"):
                self.assertEqual(reports.save(root, fmt, []).parent, root)
            current = reports.save(root, "CSV", [], script=True)
            self.assertEqual(integration.history(), [current, old])
            self.assertEqual(list(desktop.iterdir()), [old])

    def test_sudo_report_folder_uses_invoking_home(self):
        documents = self.folder / "Documents"
        documents.mkdir()
        with patch("avci.reports._sudo_owner", return_value=(501, 20)), \
             patch("avci.reports.pwd.getpwuid") as lookup, patch("avci.reports.os.chown") as chown:
            lookup.return_value.pw_dir = str(self.folder)
            root = integration.default_folder()
            self.assertEqual(root, documents / "host_avcisi")
            output = reports.save(root, "JSON", [])
            self.assertEqual([call.args[0] for call in chown.call_args_list], [root, output])

    def test_invalid_default_folder_does_not_redirect_output(self):
        with isolated_env(self.folder):
            (self.folder / "Documents").write_text("keep")
            with self.assertRaises(NotADirectoryError):
                reports.save(integration.default_folder(), "CSV", [])
            self.assertEqual((self.folder / "Documents").read_text(), "keep")
            self.assertFalse(list(self.folder.glob("*.csv")))

    def test_report_history_excludes_exports_and_symlinks(self):
        old = self.folder / "host-avcisi-08-03-2026-12-00.csv"
        old.touch()
        os.utime(old, (1, 1))
        current = reports.save(self.folder, "CSV", [], script=True)
        reports.save(self.folder, "CSV", [])
        (self.folder / "host-avcisi-08-03-2026-13-00.csv").symlink_to(current)
        self.assertEqual(integration.history(self.folder), [current, old])

    def test_csv_with_one_service_and_separator(self):
        fields = ["192.0.2.1", "-", "Apple", "80", "50", "=A|B", "", "🏗️ Enterprise,Apple,Apple",
                  "nginx, PHP"]
        rows = bridge.decode_rows(("\0".join(fields) + "\0").encode())
        self.assertEqual(rows[0].labels, "🏗️ Enterprise,Apple,Apple")
        self.assertEqual(rows[0].tech, "nginx, PHP")
        self.assertEqual(reports.summary(rows), (1, 1, 1, 0, 0, 0, 0, 1))
        path = integration.export_csv(self.folder, rows)
        self.assertEqual(reports.load(path), rows)
        self.assertEqual(reports.load(integration.export_csv(self.folder, [])), [])
        with self.assertRaises(ValueError):
            bridge.decode_rows(b"partial")

    def test_lookup_and_reject_bad_input(self):
        vendor = integration.lookup("28:6F:B9")
        self.assertIn("Nokia", vendor)
        self.assertEqual(integration.lookup("286f.b900.0000"), vendor)
        with self.assertRaises(ValueError):
            integration.lookup("--update-oui")

    def test_notification_dispatch(self):
        with patch("avci.integration._call") as call:
            integration.notify()
            call.assert_called_once_with("--report-notify")

    def test_update_cannot_replace_database_with_bad_response(self):
        path = self.folder / "mac-vendor.txt"
        path.write_text("known data")
        with self.assertRaises(ValueError):
            bridge.replace_database(b"<html>Not available</html>", path)
        self.assertEqual(path.read_text(), "known data")

    def test_update_replaces_only_after_success(self):
        path = self.folder / "mac-vendor.txt"
        path.write_text("known data")
        data = "".join(f"00-{i // 256:02x}-{i % 256:02x} (hex)   Firma {i}\r\n"
                       for i in range(10000)).encode()
        for operation in ("avci.bridge.os.replace", "avci.bridge.reports.restore_owner"):
            with self.subTest(operation=operation), patch(operation, side_effect=OSError):
                with self.assertRaises(OSError):
                    bridge.replace_database(data, path)
                self.assertEqual(list(self.folder.iterdir()), [path])
                self.assertEqual(path.read_text(), "known data")
        self.assertEqual(bridge.replace_database(data, path), 10000)
        self.assertIn("00:00:FF\tFirma 255", path.read_text())
