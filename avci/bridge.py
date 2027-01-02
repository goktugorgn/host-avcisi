"""Consume local, completed report fields from Bash. Never start a scan."""
from dataclasses import replace
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from avci import deep, integration, preferences, reports, web
from avci.options import ScanOptions, validate_options
from avci.coverage import Inventory, PortScope
from avci.integrity import Integrity
from avci.metrics import ScanMetrics
from avci.model import clean
from avci.provenance import read_run
from avci.routes import NetworkHealth, Route

IEEE = "https://standards-oui.ieee.org/oui/oui.txt"


def read_web_services(web_path):
    """Read the per-IP HTTPX TSV produced by ``bridge.py web``."""
    services = {}
    if not web_path:
        return services
    with open(web_path, encoding="utf-8") as stream:
        for line in stream:
            if not line.strip():
                continue
            ip, _, _, _, raw = line.split("\t", 4)
            services[ip] = json.loads(raw)
    return services


def decode_rows(payload, web_path=None):
    if not payload:
        return []
    fields = payload.decode("utf-8", errors="replace").split("\0")
    if fields.pop() or len(fields) % len(reports.FIELDS):
        raise ValueError("Eksik betik çıktısı. Rapor yazılmadı.")
    services = read_web_services(web_path)
    devices = []
    for i in range(0, len(fields), len(reports.FIELDS)):
        record = dict(zip(reports.FIELDS, fields[i:i + len(reports.FIELDS)]))
        if services:
            record["web_services"] = services.get(record["IP"].split(" ", 1)[0], [])
        device = reports.from_row(record, False)
        if reports.is_noise(record, device):
            continue
        devices.append(device)
    if len({d.ip for d in devices}) != len(devices):
        raise ValueError("Rapor aynı IP adresi için birden çok satır içeriyor.")
    return devices


def finish(payload, save, folder=None, port_scope=None, metrics=None, web_path=None):
    raw_health = os.environ.get("HOST_AVCISI_REPORT_HEALTH") if save and metrics else None
    health = NetworkHealth.read(json.loads(raw_health)) if raw_health else None
    raw_route = os.environ.get("HOST_AVCISI_REPORT_ROUTE") if save and metrics else None
    route = Route.read(json.loads(raw_route)) if raw_route else None
    confirmed, uncertain = [], []
    for device in decode_rows(payload, web_path):
        if device.ports == (53,) and not (device.mac or device.name or device.web_services
                                         or device.title or device.tls or device.tech):
            uncertain.append({"ip": str(device.ip), "ports": [], "other_ports": [
                {"port": 53, "protocol": "tcp", "state": "Doğrulanamadı",
                 "reason": "Yalnızca 53/TCP açık görüldü, MAC ve cihaz adı yok"}]})
        else:
            confirmed.append(device)
    devices = Inventory(confirmed, port_scope, metrics, route, health=health, unconfirmed=uncertain)
    target = os.environ.get("HOST_AVCISI_REPORT_TARGET")
    if target and metrics:
        devices.scan_info = read_run(target)
        devices.integrity = replace(Integrity.finished(target), low_traffic=os.environ.get("HOST_AVCISI_REPORT_LOW") == "1")
        if save and folder is None:
            try:
                policy = os.environ.get("HOST_AVCISI_HISTORY_POLICY")
                if policy and policy.startswith("{"):
                    options = validate_options(ScanOptions(**json.loads(policy)))
                elif policy:
                    enabled, misses, hours, *flags = policy.split(",")
                    options = validate_options(ScanOptions(track_history=enabled == "1", history_misses=misses,
                                                           history_hours=hours,
                                                           identity_suggestions=not flags or flags[0] == "1",
                                                           report_suggestions=not flags or flags[-1] == "1"))
                else:
                    options = preferences.load(preferences.settings_path())
            except (ValueError, OSError, TypeError):
                options = ScanOptions(track_history=False)
            devices.integrity = replace(devices.integrity, history_enabled=options.track_history, workspace=options.workspace)
            if not options.report_suggestions:
                options = replace(options, identity_suggestions=False)
            devices.timeline = integration.capture_history(devices, options, integration.default_folder())
    counts = reports.summary(devices)
    print(" ".join(map(str, counts)))
    if metrics:
        print(metrics.summary())
    if save:
        path = reports.save(folder or integration.default_folder(), "CSV", devices, script=folder is None)
        print(path.name if folder else path)


def deep_finish(path, target, merge=False, port_scope=None, metrics=None, web_path=None):
    raw = Path(path).read_text(encoding="utf-8", errors="replace")
    if merge:
        report = deep.merge_reports([s.strip() for s in raw.splitlines() if s.strip()], target)
    else:
        report = deep.parse_xml(raw, target)
    services = read_web_services(web_path)
    if services:
        for host in report.get("hosts", []):
            found = services.get(str(host.get("ip", "")))
            if found:
                host["web_services"] = found
    if port_scope:
        report["tcp_scope"] = port_scope.record()
    if metrics:
        report["scan_metrics"] = metrics.record()
    info = read_run(target)
    if info:
        report["scan_info"] = info.record()
    print(deep.DEEP_MARKER)
    print(deep.dump_report(report))


def replace_database(raw, path):
    entries = {}
    for match in re.finditer(rb"(?mi)^([0-9a-f]{2}-[0-9a-f]{2}-[0-9a-f]{2})[ \t]+\(hex\)[ \t]+([^\r\n]+)", raw):
        key = match[1].decode("ascii").upper().replace("-", ":")
        name = clean(match[2].decode("utf-8", errors="replace"))
        if name:
            entries[key] = name
    previous = 0
    if path.is_file():
        with path.open("rb") as stream:
            previous = sum(1 for line in stream if line.strip())
    if len(entries) < max(10000, previous * 0.95):
        raise ValueError("IEEE verisi eksik veya geçersiz. Mevcut dosya korunuyor.")
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".oui-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            for key, value in entries.items():
                stream.write(f"{key}\t{value}\n")
        reports.restore_owner(tmp)
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)
    return len(entries)


def update():
    result = subprocess.run(["curl", "-q", "--proto", "=https", "--fail", "--silent",
                             "--show-error", "--max-time", "40", "--max-filesize", "33554432",
                             IEEE], stdout=subprocess.PIPE, check=True, timeout=43)
    count = replace_database(result.stdout, integration.DATABASE)
    print(f"Üretici dosyası güncellendi · {count} kayıt")


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["update"]:
            update()
        elif sys.argv[1:] == ["web"]:
            web.write_summary(sys.stdin, sys.stdout)
        elif len(sys.argv) in (3, 4) and sys.argv[1] == "metrics":
            print(ScanMetrics.from_run(*sys.argv[2:]).summary())
        elif len(sys.argv) in (4, 6, 7, 8) and sys.argv[1] in ("deep", "deep-merge"):
            profile = PortScope(*sys.argv[4:6]) if len(sys.argv) >= 6 else None
            metrics = ScanMetrics.from_run(*sys.argv[6:]) if len(sys.argv) >= 7 else None
            deep_finish(sys.argv[2], sys.argv[3], sys.argv[1] == "deep-merge", profile, metrics,
                        os.environ.get("HOST_AVCISI_DEEP_WEB") or None)
        elif len(sys.argv) in (5, 6, 7, 8) and sys.argv[1] == "finish" and sys.argv[2] in ("0", "1"):
            metrics = ScanMetrics.from_run(*sys.argv[5:7]) if len(sys.argv) >= 6 else None
            finish(sys.stdin.buffer.read(), sys.argv[2] == "1", port_scope=PortScope(*sys.argv[3:5]),
                   metrics=metrics, web_path=sys.argv[7] if len(sys.argv) == 8 else None)
        elif len(sys.argv) in (3, 4) and sys.argv[1] == "finish" and sys.argv[2] in ("0", "1"):
            directory = Path(sys.argv[3]) if len(sys.argv) == 4 else None
            finish(sys.stdin.buffer.read(), sys.argv[2] == "1", directory)
        else:
            raise ValueError("Geçersiz rapor işlemi.")
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        sys.exit(clean(exc))
