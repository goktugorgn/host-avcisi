"""Exercise Git updates with local repositories, never GitHub."""
import curses
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from avci import cli, upgrade
from avci.tui import App
from tests.environment import isolated_env


class UpdateTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.remote = Path(folder.name) / "local upstream"
        self.checkout = Path(folder.name) / "local checkout"
        self.settings_path = Path(folder.name) / "config" / "settings.json"
        environment = isolated_env(Path(folder.name))
        environment.start()
        self.addCleanup(environment.stop)
        self.remote.mkdir()
        self.git(self.remote, "init", "-q")
        self.git(self.remote, "symbolic-ref", "HEAD", "refs/heads/main")
        (self.remote / "mac-vendor.txt").write_text("original")
        self.commit("one")
        self.git(self.remote, "clone", "--depth", "1", self.remote.as_uri(), str(self.checkout))
        request = patch.object(upgrade, "urlopen")
        self.request = request.start()
        self.addCleanup(request.stop)
        self.request.return_value.__enter__.return_value.read.return_value = b'__version__ = "4.0.0"\n'
        for change in (patch.object(upgrade, "ROOT", self.checkout),
                       patch.object(upgrade, "ORIGINS", {self.remote.as_uri()})):
            change.start()
            self.addCleanup(change.stop)

    def git(self, path, *args):
        subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                        "-c", "commit.gpgsign=false", *args], cwd=path, capture_output=True, check=True)

    def commit(self, value):
        (self.remote / "app.txt").write_text(value)
        self.git(self.remote, "add", ".")
        self.git(self.remote, "commit", "-qm", value)

    def test_current_survives_reopen_and_failed_check(self):
        app = App(settings_path=self.settings_path)
        self.assertFalse(app.update_checked)
        app.screen = Mock()
        app.progress = False
        with patch("avci.tui.dialogs.choose", return_value=1):
            app.handle("y")
        self.assertTrue(app.update_checked)
        self.assertIsNone(app.pending_update)
        with patch.object(upgrade, "check", side_effect=ValueError("offline")) as check:
            reopened = App(settings_path=self.settings_path)
            check.assert_not_called()
            self.assertTrue(reopened.update_checked)
            reopened.screen = Mock()
            reopened.progress = False
            with self.assertRaisesRegex(ValueError, "offline"):
                reopened.check_upgrade()
        self.assertTrue(App(settings_path=self.settings_path).update_checked)

    @patch("avci.upgrade.__version__", "3.9.6")
    def test_deferred_update_restored_offline_then_applied(self):
        self.commit("two")
        app = App(settings_path=self.settings_path)
        app.screen = Mock()
        app.progress = False
        with patch("avci.tui.dialogs.choose", side_effect=[1, None]):
            app.handle("y")
        self.request.reset_mock()
        with patch.object(upgrade, "_git", wraps=upgrade._git) as git:
            reopened = App(settings_path=self.settings_path)
            git.assert_called_once_with("rev-parse", "HEAD")
        self.request.assert_not_called()
        self.assertEqual(reopened.pending_update.version, "4.0.0")
        self.assertFalse((self.checkout / ".git/FETCH_HEAD").exists())
        reopened.screen = Mock()
        reopened.progress = False
        with patch("avci.tui.dialogs.choose", return_value=1):
            reopened.handle("Y")
        self.assertTrue(reopened.restart_required)
        updated = App(settings_path=self.settings_path)
        self.assertTrue(updated.update_checked)
        self.assertIsNone(updated.pending_update)

    def test_invalid_or_unrelated_check_is_ignored(self):
        self.settings_path.parent.mkdir()
        cache = self.settings_path.with_name("update-check.json")
        for content in ("bad", "[]", "{}", '{"current": null, "target": "", "version": ""}'):
            cache.write_text(content)
            self.assertFalse(App(settings_path=self.settings_path).update_checked)
        upgrade.check(settings_path=self.settings_path)
        self.git(self.checkout, "commit", "--allow-empty", "-qm", "unrelated")
        self.assertFalse(App(settings_path=self.settings_path).update_checked)

    @patch("avci.upgrade.__version__", "3.9.5")
    def test_check_then_apply_with_local_database(self):
        self.assertIsNone(upgrade.check())
        self.request.assert_not_called()
        self.commit("two")
        database = self.checkout / "mac-vendor.txt"
        database.write_text("custom")
        update = upgrade.check()
        self.request.assert_called_once_with(
            f"https://raw.githubusercontent.com/goktugorgn/host-avcisi/{update.target}/avci/__init__.py", timeout=3)
        self.assertEqual(update.version, "4.0.0")
        self.assertIn("v4.0.0", update.summary)
        self.assertEqual((self.checkout / "app.txt").read_text(), "one")
        self.assertFalse((self.checkout / ".git/FETCH_HEAD").exists())
        update.apply()
        self.assertEqual((self.checkout / "app.txt").read_text(), "two")
        self.assertEqual(database.read_text(), "custom")
        self.assertIsNone(upgrade.check())

    def test_version_unavailable_still_offers_commit(self):
        self.commit("two")
        self.request.side_effect = TimeoutError()
        update = upgrade.check()
        self.assertEqual(update.version, "")
        self.assertEqual(update.summary, f"{update.current[:8]} → {update.target[:8]}")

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
    @patch("avci.upgrade.__version__", "3.9.5")
    @patch("avci.upgrade.urlopen")
    def test_only_newer_versions_are_announced(self, request):
        for value, expected in (("3.10.0", "3.10.0"), ("3.9.5", ""), ("3.9.4", ""), ("bad", "")):
            with self.subTest(value=value):
                request.return_value.__enter__.return_value.read.return_value = f'__version__ = "{value}"'.encode()
                self.assertEqual(upgrade._newer_version("a" * 40), expected)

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
            choose.side_effect = [1, 0, None, 1]
            app.handle("y")
            self.assertIs(app.pending_update, check.return_value)
            app.handle("Y")
            check.return_value.apply.assert_not_called()
            app.handle("\t")
            self.assertIs(app.pending_update, check.return_value)
            app.focus = 6 + next(i for i, action in enumerate(app.actions()) if action[0] == "x")
            app.handle(curses.KEY_RIGHT)
            self.assertEqual(app.actions()[app.focus - 6][0], "y")
            app.handle("\r")
            check.assert_called_once()
            check.return_value.apply.assert_called_once()
            self.assertIsNone(app.pending_update)
            self.assertTrue(app.restart_required)

    @patch("avci.tui.dialogs.choose", side_effect=[1, None, 2])
    @patch("avci.upgrade.check")
    def test_explicit_recheck_clears_badge_if_current(self, check, choose):
        app = App()
        app.screen = Mock()
        app.progress = False
        update = Mock()
        check.side_effect = [update, None]
        app.handle("y")
        self.assertIs(app.pending_update, update)
        app.handle("y")
        self.assertEqual(check.call_count, 2)
        self.assertIsNone(app.pending_update)
        update.apply.assert_not_called()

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
