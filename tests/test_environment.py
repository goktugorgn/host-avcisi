import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tests.environment import child_env, isolated_env


class EnvironmentTests(unittest.TestCase):
    def test_child_isolation_and_parent_restoration(self):
        inherited = {"HOST_AVCISI_RUN_FILE": "old", "HOST_AVCISI_REPORT_HEALTH": "bad",
                     "SUDO_USER": "demo", "GIT_DIR": "other", "BASH_ENV": "profile"}
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, inherited):
            home = Path(folder)
            before = dict(os.environ)
            child = child_env(home)
            self.assertTrue(inherited.keys().isdisjoint(child))
            self.assertEqual(child["HOME"], folder)
            self.assertEqual(child["XDG_CONFIG_HOME"], str(home / ".config"))
            self.assertEqual(dict(os.environ), before)
            with isolated_env(home, HOST_AVCISI_RUN_FILE="fixture"):
                self.assertEqual(os.environ["HOST_AVCISI_RUN_FILE"], "fixture")
                self.assertNotIn("GIT_DIR", os.environ)
            self.assertEqual(dict(os.environ), before)
