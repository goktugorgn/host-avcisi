import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from avci import preferences
from avci.options import ScanOptions
from avci.tui import App


class PreferenceTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "config" / "settings.json"

    def test_only_settings_survive_restart(self):
        app = App(settings_path=self.path)
        self.assertFalse(self.path.exists())
        app.screen = Mock()
        app.inputs[0].value = "192.0.2.5"
        app.stealth = True
        options = ScanOptions(engine="nmap", intel=False)
        with patch("avci.tui.dialogs.scan_settings", return_value=options):
            app.settings()
        reopened = App(settings_path=self.path)
        self.assertEqual(reopened.options, options)
        self.assertFalse(reopened.stealth)
        self.assertEqual(reopened.inputs[0].value, "")
        self.assertEqual(set(json.loads(self.path.read_text())), set(vars(options)))
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_invalid_file_preserved_and_defaults_used(self):
        self.path.parent.mkdir()
        for value in ('{', '[]', '{"intel":"false"}', '{"engine":"invalid"}'):
            self.path.write_text(value)
            app = App(settings_path=self.path)
            self.assertTrue(app.error)
            self.assertEqual(app.options, ScanOptions())
            self.assertEqual(self.path.read_text(), value)

    def test_failed_save_keeps_previous_file(self):
        preferences.save(self.path, ScanOptions())
        app = App(settings_path=self.path)
        app.screen = Mock()
        with patch("avci.preferences.os.replace", side_effect=PermissionError), \
             patch("avci.tui.dialogs.scan_settings", return_value=ScanOptions(intel=False)):
            app.settings()
        self.assertTrue(app.error)
        self.assertFalse(app.options.intel)
        self.assertEqual(preferences.load(self.path), ScanOptions())
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_older_settings_without_os_detect_load_with_it_off(self):
        self.path.parent.mkdir(parents=True)
        self.path.write_text(json.dumps({"engine": "nmap", "intel": False, "rate": "500"}))
        options = preferences.load(self.path)
        self.assertEqual(options.engine, "nmap")
        self.assertFalse(options.intel)
        self.assertEqual(options.rate, "500")
        self.assertFalse(options.os_detect)
        self.assertEqual(options.nse_profile, "standard")
        self.assertEqual(options.speed_profile, "balanced")
        self.assertFalse(options.timeout_limits)
