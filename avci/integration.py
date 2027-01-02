"""Host Avcısı's fixed local operations and report history."""
from datetime import datetime
from dataclasses import replace
from pathlib import Path
import re
import subprocess
import sqlite3

from .model import clean
from . import approvals, preferences
from .reports import cells, csv_workspace, default_folder, load, save
from .suggestions import propose
from .timeline import Timeline, scope_key, timestamp

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "host_avcisi.sh"
DATABASE = ROOT / "mac-vendor.txt"
# Original --save filenames and the new collision-proof script filenames.
REPORT = re.compile(r"host-avcisi-(?:\d{2}-\d{2}-\d{4}-\d{2}-\d{2}|betik-\d{8}-\d{6}-[\w-]+)\.csv")


def history(folder=None, *, workspace=None):
    current = default_folder()
    folders = [folder or current]
    if folders[0] == current and current.name == "host_avcisi":
        # Read pre-migration reports in place without moving or copying them.
        home = current.parent.parent
        desktop = home / "Desktop"
        folders.append(desktop if desktop.is_dir() else home)
    entries = []
    for directory in folders:
        for path in directory.glob("host-avcisi-*.csv"):
            if not REPORT.fullmatch(path.name) or path.is_symlink():
                continue
            try:
                if path.is_file() and (workspace is None or csv_workspace(path) == workspace):
                    entries.append((path.stat().st_mtime_ns, path))
            except (OSError, ValueError, RecursionError):
                continue
    return [path for _, path in sorted(entries, reverse=True)]


def capture_history(rows, options, folder, at=None, *, hints_only=False, approval_file=None):
    """Replay only earlier automatic reports, stopping at the latest snapshot."""
    key = scope_key(rows)
    if not options.track_history or key is None:
        return None
    fresh = at is None
    if fresh:
        at = int(datetime.now().timestamp())
    try:
        paths = history(folder)
    except OSError:
        return None
    earlier = [(stamp, path) for path in paths for stamp in (timestamp(path),)
               if stamp is not None and stamp < at]
    pending = []
    previous = None
    used = set()
    latest = None
    for stamp, path in sorted(earlier, reverse=True):
        if stamp in used:
            continue
        try:
            prior = load(path)
        except (ValueError, OSError, OverflowError, RecursionError):
            continue
        if scope_key(prior) != key:
            continue
        used.add(stamp)
        if latest is None:
            latest = prior
            if hints_only:
                break
        if prior.timeline and prior.timeline.at < at:
            previous = prior.timeline
            break
        pending.append((stamp, prior))
    for stamp, prior in reversed(pending):
        previous = Timeline.advance(previous, prior, stamp, options)
    if latest is not None and options.identity_suggestions:
        hints = propose(latest, rows)
        rows[:] = [replace(d, suggestion=hints.get(d.ip)) for d in rows]
    if hints_only:
        return None
    result = Timeline.advance(previous, rows, at, options)
    if fresh and options.recall_approvals:
        path = approval_file or preferences.settings_path().with_name("identity.db")
        try:
            result = approvals.recall(path, options, rows, result)
        except (sqlite3.Error, OSError, ValueError, TypeError, KeyError, AttributeError):
            rows.identity_warning = "Kimlik hafızası okunamadı. Onaylar uygulanmadı."
    return result


def database_info():
    if not DATABASE.is_file():
        return "Üretici dosyası bulunamadı"
    date = datetime.fromtimestamp(DATABASE.stat().st_mtime).strftime("%d.%m.%Y")
    with DATABASE.open("rb") as stream:
        count = sum(1 for line in stream if line.strip())
    return f"{count} kayıt · {date}"


def _call(*args, timeout=5, payload=""):
    try:
        result = subprocess.run(["/bin/bash", str(SCRIPT), *args], cwd=ROOT,
                                input=payload, capture_output=True, text=True,
                                encoding="utf-8", errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise ValueError("Betik zaman aşımına uğradı.") from exc
    if result.returncode:
        raise ValueError(clean(result.stderr or result.stdout) or "İşlem tamamlanamadı.")
    return result.stdout.strip()


def export_csv(folder, devices):
    # The Bash bridge transports only the nine inventory columns.
    if (getattr(devices, "port_scope", None) or getattr(devices, "metrics", None)
            or getattr(devices, "scan_info", None)
            or getattr(devices, "health", None) or getattr(devices, "route", None) or getattr(devices, "unconfirmed", ())
            or getattr(devices, "deep_settings", None) or getattr(devices, "integrity", None)
            or getattr(devices, "timeline", None)
            or any(device.deep_host is not None or device.web_services or device.previous_ip or device.suggestion or device.identity_source for device in devices)):
        return save(folder, "CSV", devices)
    payload = "".join(value + "\0" for device in devices for value in cells(device))
    result = _call("--report-output", str(folder.absolute()), timeout=30, payload=payload)
    name = result.splitlines()[-1] if result else ""
    if not re.fullmatch(r"host-avcisi-[\w-]+\.csv", name) or not (folder / name).is_file():
        raise ValueError("Betik CSV kaydını doğrulayamadı.")
    return folder / name


def lookup(mac):
    return clean(_call("--vendor", mac))


def update_database():
    return _call("--update-oui", timeout=50)


def notify():
    _call("--report-notify")
