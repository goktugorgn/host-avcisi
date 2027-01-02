"""Run Host Avcısı Bash scans without blocking the terminal event loop."""
from dataclasses import asdict, dataclass
from ipaddress import IPv4Address, IPv4Network
import os
import json
from pathlib import Path
import re
import shutil
import signal
import subprocess
import time
from typing import Optional, Tuple

from . import integration
from .coverage import DeepSettings
from .model import clean
from .options import ScanOptions, httpx_args, option_args, shared_args, validate_options

ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
STEP = re.compile(r"\[(\d+)/6\]")
CSV_SAVED = "CSV saved (Excel-ready):"


@dataclass(frozen=True)
class Plan:
    """A validated script invocation. Arguments never pass through a shell."""
    target: str
    args: Tuple[str, ...]
    stealth: bool = False
    deep: bool = False
    password: Optional[str] = None
    engine: str = ""
    report_route: str = ""
    history_policy: str = ""
    deep_settings: Optional[DeepSettings] = None
    options: ScanOptions = ScanOptions()
    progress_dir: str = ""
    report_health: str = ""
    notifications: bool = False

    @property
    def argv(self):
        return ["/bin/bash", str(integration.SCRIPT), *self.args]

    @property
    def label(self):
        return "Derin tarama" if self.deep else "Düşük Trafik Modu" if self.stealth else "Ağ taraması"


@dataclass(frozen=True)
class Result:
    returncode: Optional[int]
    output: str
    cancelled: bool = False


def scan_plan(network, stealth=False, options=None):
    """Build the full script scan with the selected engine and tuning options."""
    if network is None:
        raise ValueError("Ağ taraması için IP adresi veya CIDR girin.")
    opts = validate_options(options or ScanOptions())
    args = [str(network), "--save"]
    if stealth:
        args += ["--stealth"]
    args += option_args(opts, stealth=stealth)
    return Plan(str(network), tuple(args), stealth=bool(stealth), engine=opts.engine, options=opts,
                history_policy=json.dumps({k: getattr(opts, k) for k in (
                    "workspace", "track_history", "history_misses", "history_hours",
                    "identity_suggestions", "report_suggestions", "recall_approvals")}))


def deep_plan(ip, password=None, options=None):
    """Accept one IPv4 address or a CIDR subnet for a full deep scan."""
    raw = str(ip).strip()
    try:
        if "/" in raw:
            target = str(IPv4Network(raw, strict=False))
        else:
            target = str(IPv4Address(raw))
    except ValueError:
        raise ValueError("Geçersiz IPv4 adresi veya CIDR. Örnek 192.168.1.50 veya 192.168.1.0/24") from None
    args = ["--deep", target]
    engine = "auto"
    opts = validate_options(options) if options is not None else ScanOptions()
    if options is not None:
        engine = opts.engine
        args += shared_args(opts, deep=True)
        args += httpx_args(opts)
        if opts.os_detect:
            args.append("--os-detect")
        if opts.nse_profile != "standard":
            args += ["--nse-profile", opts.nse_profile]
        if opts.speed_profile != "balanced":
            args += ["--speed-profile", opts.speed_profile]
        if opts.timeout_limits:
            args.append("--timeout-limits")
    args.append("--deep-json")
    settings = DeepSettings(opts.speed_profile, opts.timeout_limits)
    return Plan(target, tuple(args), deep=True, password=password, engine=engine, deep_settings=settings, options=opts)


def needs_password():
    """True when deep scan needs a sudo password from the interface."""
    if os.geteuid() == 0 or not shutil.which("sudo"):
        return False
    try:
        result = subprocess.run(["sudo", "-n", "true"], stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                timeout=3)
    except (OSError, subprocess.SubprocessError):
        return True
    return result.returncode != 0


def _strip(text):
    return ANSI.sub("", text or "")


def _lines(text):
    lines = []
    for raw in _strip(text).replace("\r", "\n").splitlines():
        value = clean(raw)
        # Nmap sometimes emits non-fatal NSOCK bind warnings that would
        # otherwise replace the useful last progress line.
        if value and "NSOCK ERROR" not in value:
            lines.append(value)
    return lines


def last_line(text):
    lines = _lines(text)
    return lines[-1] if lines else ""


def tail(text, limit=1400, count=6):
    """Compact recent output for progress and error dialogs."""
    lines = _lines(text)[-count:]
    value = "  ·  ".join(lines)
    if len(value) > limit:
        value = "…" + value[-limit:]
    return value


def output_lines(text, limit=400):
    return _lines(text)[-limit:]


def percent(text):
    found = STEP.findall(_strip(text))
    if not found:
        return None
    return min(100, max(0, int(found[-1]) * 100 // 6))


def saved_report(output):
    """Return the CSV path printed by the script after a successful --save."""
    lines = _strip(output).replace("\r", "\n").splitlines()
    for line in reversed(lines):
        if CSV_SAVED not in line:
            continue
        raw = line.split(CSV_SAVED, 1)[1].strip()
        path = Path(raw).expanduser()
        if path.is_file():
            return path
    return None


def _stop(process):
    if process.poll() is not None:
        return

    def signal_process(sig):
        try:
            os.killpg(process.pid, sig)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                process.send_signal(sig)
            except (ProcessLookupError, OSError):
                pass

    signal_process(signal.SIGTERM)
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        signal_process(signal.SIGKILL)
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass


def run(plan, tick=None, interval=0.05, *, on_start=None):
    """Run a plan in its own process group.

    ``tick`` receives the output so far and returns False to cancel. The child
    never receives the curses terminal; a provided sudo password is written to
    its stdin, not to argv or the screen.
    """
    env = os.environ.copy()
    env.setdefault("PYTHONUTF8", "1")
    env["HOST_AVCISI_REPORT_OPTIONS"] = json.dumps(dict(asdict(plan.options),
        progress=bool(plan.progress_dir), notifications=plan.notifications))
    env.pop("HOST_AVCISI_REPORT_ROUTE", None)
    env.pop("HOST_AVCISI_REPORT_HEALTH", None)
    if plan.report_health and not plan.deep:
        env["HOST_AVCISI_REPORT_HEALTH"] = plan.report_health
    if plan.history_policy:
        env["HOST_AVCISI_HISTORY_POLICY"] = plan.history_policy
    if plan.report_route and not plan.deep:
        env["HOST_AVCISI_REPORT_ROUTE"] = plan.report_route
    env.pop("HOST_AVCISI_PANEL", None)
    if plan.progress_dir:
        env["TMPDIR"] = plan.progress_dir
        env["HOST_AVCISI_PANEL"] = "1"
    if plan.deep:
        env["HOST_AVCISI_SUDO_STDIN"] = "1"
    stdin = subprocess.PIPE if plan.password is not None else subprocess.DEVNULL
    process = subprocess.Popen(plan.argv, cwd=integration.ROOT, env=env, stdin=stdin,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               start_new_session=True)
    if plan.password is not None:
        try:
            process.stdin.write((plan.password + "\n").encode("utf-8"))
            process.stdin.flush()
        except (BrokenPipeError, OSError):
            pass
        finally:
            try:
                process.stdin.close()
            except OSError:
                pass

    descriptor = process.stdout.fileno()
    os.set_blocking(descriptor, False)
    buffer = bytearray()
    eof = False
    cancelled = False

    def drain():
        nonlocal eof
        while not eof:
            try:
                chunk = os.read(descriptor, 65536)
            except BlockingIOError:
                break
            if not chunk:
                eof = True
                break
            buffer.extend(chunk)

    try:
        if on_start is not None:
            on_start(process.pid)
        while True:
            drain()
            output = buffer.decode("utf-8", errors="replace")
            if tick is not None and tick(output) is False:
                cancelled = True
                break
            if process.poll() is not None:
                break
            time.sleep(interval)
    finally:
        if cancelled:
            _stop(process)
        if process.poll() is None:
            _stop(process)
        drain()
        try:
            process.stdout.close()
        except OSError:
            pass
    output = buffer.decode("utf-8", errors="replace")
    return Result(process.returncode, output, cancelled)
