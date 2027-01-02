"""Keep test reports and subprocesses independent of the invoking session."""
import os
from unittest.mock import patch


def child_env(home, **overrides):
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(("HOST_AVCISI_", "SUDO_", "GIT_"))
           and key not in ("BASH_ENV", "ENV")}
    env.update(HOME=str(home), XDG_CONFIG_HOME=str(home / ".config"),
               GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    env.update(overrides)
    return env


def isolated_env(home, **overrides):
    return patch.dict(os.environ, child_env(home, **overrides), clear=True)
