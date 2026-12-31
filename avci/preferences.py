"""Persist the validated settings panel separately from session data."""
from dataclasses import asdict
import json
import os
from pathlib import Path
import tempfile

from .options import ScanOptions, validate_options


def settings_path():
    root = Path(os.environ.get("XDG_CONFIG_HOME", ""))
    if not root.is_absolute():
        root = Path.home() / ".config"
    return root / "host-avcisi" / "settings.json"


def load(path):
    try:
        values = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return ScanOptions()
    defaults = asdict(ScanOptions())
    if not isinstance(values, dict) or any(
        key not in defaults or type(value) is not type(defaults[key])
        for key, value in values.items()
    ):
        raise ValueError("Geçersiz ayar dosyası.")
    return validate_options(ScanOptions(**values))


def save(path, options):
    save_json(path, asdict(validate_options(options)))


def save_json(path, values):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".settings-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(values, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)
