"""Exercise Git updates with local repositories, never GitHub."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from avci import cli, upgrade
from avci.tui import App


class UpdateTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.remote = Path(folder.name) / "local upstream"
        self.checkout = Path(folder.name) / "local checkout"
        self.remote.mkdir()
        self.git(self.remote, "init", "-q")
        self.git(self.remote, "symbolic-ref", "HEAD", "refs/heads/main")
        (self.remote / "mac-vendor.txt").write_text("original")
        self.commit("one")
        self.git(self.remote, "clone", "--depth", "1", self.remote.as_uri(), str(self.checkout))
        for change in (patch.object(upgrade, "ROOT", self.checkout),
                       patch.object(upgrade, "ORIGINS", {self.remote.as_uri()}),
                       patch.dict(os.environ, {"SUDO_USER": ""})):
            change.start()
            self.addCleanup(change.stop)

    def git(self, path, *args):
        subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                        "-c", "commit.gpgsign=false", *args], cwd=path, capture_output=True, check=True)

    def commit(self, value):
        (self.remote / "app.txt").write_text(value)
        self.git(self.remote, "add", ".")
        self.git(self.remote, "commit", "-qm", value)

    def test_check_then_apply_with_local_database(self):
        self.assertIsNone(upgrade.check())
        self.commit("two")
        database = self.checkout / "mac-vendor.txt"
        database.write_text("custom")
        update = upgrade.check()
        self.assertEqual((self.checkout / "app.txt").read_text(), "one")
        self.assertFalse((self.checkout / ".git/FETCH_HEAD").exists())
        update.apply()
        self.assertEqual((self.checkout / "app.txt").read_text(), "two")
        self.assertEqual(database.read_text(), "custom")
        self.assertIsNone(upgrade.check())

    def test_new_remote_commit_requires_new_confirmation(self):
        self.commit("two")
        update = upgrade.check()
        self.commit("three")
        with self.assertRaisesRegex(ValueError, "commit değişti"):
            update.apply()
        self.assertEqual((self.checkout / "app.txt").read_text(), "one")

    def test_local_changes_block_apply(self):
        self.commit("two")
        update = upgrade.check()
        (self.checkout / "app.txt").write_text("mine")
        with self.assertRaisesRegex(ValueError, "Yerel"):
            update.apply()
        self.assertEqual((self.checkout / "app.txt").read_text(), "mine")

    def test_origin_and_branch(self):
        with patch.object(upgrade, "ORIGINS", set()), self.assertRaisesRegex(ValueError, "origin"):
            upgrade.check()
        self.git(self.checkout, "checkout", "-b", "topic")
        with self.assertRaisesRegex(ValueError, "main"):
            upgrade.check()

    def test_local_database_conflict(self):
        (self.remote / "mac-vendor.txt").write_text("upstream database")
        self.commit("two")
        (self.checkout / "mac-vendor.txt").write_text("mine")
        with self.assertRaises(ValueError):
            upgrade.check().apply()
        self.assertEqual((self.checkout / "mac-vendor.txt").read_text(), "mine")
        self.assertEqual((self.checkout / "app.txt").read_text(), "one")


class ConsentTests(unittest.TestCase):
    @patch("avci.tui.dialogs.choose")
    @patch("avci.upgrade.check")
    def test_first_launch_and_menu(self, check, choose):
        with tempfile.TemporaryDirectory() as folder:
            app = App(settings_path=Path(folder) / "settings.json")
            app.screen = Mock()
            app.progress = False
            choose.return_value = 0
            app.upgrade_app(first=True)
            self.assertTrue((Path(folder) / "update-asked").exists())
            check.assert_not_called()
            check.return_value = Mock(current="12345678", target="87654321")
            choose.side_effect = [1, 0, 1, 1]
            app.handle("y")
            check.return_value.apply.assert_not_called()
            app.handle("Y")
            check.return_value.apply.assert_called_once()

    @patch("sys.argv", ["hostavcisi", "--upgrade"])
    @patch("avci.upgrade.check")
    def test_cli_requires_consent(self, check):
        with patch("builtins.input", return_value=""):
            self.assertEqual(cli.main(), 0)
        check.assert_not_called()
        check.return_value = Mock(current="12345678", target="87654321")
        with patch("builtins.input", side_effect=["e", "hayır"]):
            self.assertEqual(cli.main(), 0)
        check.return_value.apply.assert_not_called()
