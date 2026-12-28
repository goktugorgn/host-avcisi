import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from avci import bridge, integration, reports


class ScriptBridgeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)

    def test_ui_entry_point_from_other_directory(self):
        process = subprocess.run([str(integration.SCRIPT), "--ui", "--version"],
                                 cwd=self.folder, capture_output=True, text=True, check=True)
        self.assertTrue(process.stdout.startswith("hostavcisi "))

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
