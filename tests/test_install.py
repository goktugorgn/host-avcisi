"""Run the installer in an isolated home, without touching shell profiles."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from avci import __version__


ROOT = Path(__file__).resolve().parents[1]


class InstallTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name) / "user home"
        self.home.mkdir()
        self.link = self.home / ".local" / "bin" / "hostavcisi"
        self.env = dict(os.environ, HOME=str(self.home), PATH=str(self.link.parent) + os.pathsep + os.environ["PATH"])

    def install(self):
        return subprocess.run(["/bin/bash", str(ROOT / "install.sh")], env=self.env,
                              cwd=self.home, text=True, capture_output=True, timeout=20)

    def test_install_twice_and_launch_outside_checkout(self):
        for _ in range(2):
            result = self.install()
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(self.link.is_symlink())
            self.assertTrue(self.link.samefile(ROOT / "hostavcisi"))
        version = subprocess.check_output(["hostavcisi", "--version"], cwd=self.home, env=self.env,
                                          text=True, timeout=10)
        self.assertEqual(version.strip(), f"hostavcisi {__version__}")
        self.assertEqual({p.name for p in self.home.iterdir()}, {".local"})

    def test_preserves_existing_command(self):
        self.link.parent.mkdir(parents=True)
        self.link.write_text("existing program")
        self.assertNotEqual(self.install().returncode, 0)
        self.assertEqual(self.link.read_text(), "existing program")

    def test_preserves_broken_link(self):
        self.link.parent.mkdir(parents=True)
        self.link.symlink_to("missing")
        self.assertNotEqual(self.install().returncode, 0)
        self.assertEqual(os.readlink(self.link), "missing")

    def test_missing_python_does_not_create_link(self):
        self.env["PATH"] = str(self.home)
        (self.home / "dirname").symlink_to("/usr/bin/dirname")
        result = self.install()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Python", result.stderr)
        self.assertFalse(self.link.is_symlink())
