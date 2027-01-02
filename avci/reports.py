"""File adapters for the original CSV schema and the new structured reports."""
import csv
from datetime import datetime
from ipaddress import IPv4Address
import json
from pathlib import Path
import pwd
import re
import sys
import tempfile
import os

from . import deep, reachability
from .coverage import DeepSettings, Inventory, PortScope
from .html_report import write_html
from .integrity import Integrity
from .metrics import ScanMetrics
from .model import Device, clean, os_matches, parse_ports
from .roles import classify
from .provenance import ScanInfo
from .routes import NetworkHealth, Route
from .suggestions import Suggestion
from .approvals import SOURCES
from .timeline import Timeline, previous_addresses
from .web import WebService

FIELDS = ("IP", "MAC", "VENDOR", "OPEN_PORTS", "CF", "TITLE", "SSL/TLS", "LABELS", "TECH")
SCAN_FIELDS = ("SCAN_INFO_JSON",)
HEALTH_FIELDS = ("NETWORK_HEALTH_JSON",)
ROUTE_FIELDS = ("ROUTE_JSON",)
OS_FIELDS = ("OS_NAME", "OS_ACCURACY", "OS_FAMILY", "OS_VENDOR", "OS_TYPE", "OS_GEN")
UNCONFIRMED_FIELDS = ("NMAP_UNCONFIRMED_JSON",)
HISTORY_FIELDS = ("DEVICE_HISTORY_JSON",)
INTEGRITY_FIELDS = ("SCAN_INTEGRITY_JSON",)
DEEP_FIELDS = ("SPEED_PROFILE", "TIMEOUT_LIMITS")
SCOPE_FIELDS = ("PORT_MODE", "TCP_SCOPE")
METRIC_FIELDS = ("SCAN_DURATION_MS", "SCAN_TRAFFIC_BYTES", "PING_PAYLOAD_SENT_BYTES",
                 "NMAP_RAW_SENT_PACKETS", "NMAP_RAW_SENT_BYTES")
FORMATS = ("CSV", "JSON", "HTML")
CATEGORIES = {"Enterprise": "Kurumsal", "IoT": "IoT / Akıllı ev", "Virt": "Sanallaştırma",
              "Storage": "Depolama / NAS", "Network": "Ağ ekipmanı", "Apple": "Apple / AirPlay"}


def _sudo_owner():
    """Return the invoking user's ids when running under sudo."""
    if os.geteuid() != 0:
        return None
    user = os.environ.get("SUDO_USER", "")
    if not user or user == "root":
        return None
    try:
        uid = int(os.environ["SUDO_UID"])
        gid = int(os.environ["SUDO_GID"])
    except (KeyError, ValueError):
        try:
            entry = pwd.getpwnam(user)
        except KeyError:
            return None
        uid, gid = entry.pw_uid, entry.pw_gid
    return None if uid == 0 else (uid, gid)


def restore_owner(path):
    """Give files created under sudo back to the user who invoked sudo."""
    owner = _sudo_owner()
    if not owner:
        return
    os.chown(path, *owner, follow_symlinks=False)


def default_folder():
    """Resolve the user's Documents folder even when sudo resets HOME."""
    owner = _sudo_owner()
    home = Path(pwd.getpwuid(owner[0]).pw_dir) if owner else Path.home()
    return home / "Documents" / "host_avcisi"


def _prepare_default_folder(folder):
    # Never change permissions or ownership of existing directories.
    for directory in (folder.parent, folder):
        try:
            directory.mkdir(mode=0o700)
        except FileExistsError:
            if not directory.is_dir():
                raise NotADirectoryError(f"Rapor klasörü oluşturulamadı · {directory}") from None
        else:
            restore_owner(directory)


def summary(devices):
    """Count a given category at most once per row, from labels only."""
    counts = dict.fromkeys(CATEGORIES, 0)
    for device in devices:
        tags = {tag.strip().split()[-1].rstrip("*") for tag in device.labels.split(",") if tag.strip()}
        if "Apple/AirPlay" in tags:
            tags.add("Apple")
        for tag in tags.intersection(counts):
            counts[tag] += 1
    return len(devices), sum(len(d.ports) for d in devices), *counts.values()


def cells(device):
    return (device.display_ip, device.mac, device.vendor, device.services,
            device.confidence, device.title, device.tls, device.labels, device.tech)


def safe_cell(text):
    if text.startswith(("=", "+", "-", "@", "'")) and text != "-":
        return "'" + text
    return text


def _incomplete(value):
    return "incomplete" in clean(value).lower()


def _has_incomplete_marker(row):
    return any(_incomplete(value) for key, value in row.items()
               if str(key).upper() in ("MAC", "VENDOR"))


def is_noise(row, device):
    """True for an ARP-incomplete row with no inventory information besides its IP."""
    return _has_incomplete_marker(row) and not (
        device.name or device.mac or device.vendor or device.ports
        or device.title or device.tls or device.labels or device.web_services)


def from_row(row, is_csv):
    if not isinstance(row, dict) or None in row:
        raise ValueError("Sütun sayısı başlıkla uyuşmuyor.")
    data = {str(k).upper(): v for k, v in row.items()}

    def field(key):
        value = clean(data.get(key))
        if is_csv and value.startswith(("'=", "'+", "'-", "'@", "''")):
            value = value[1:]
        return "" if value == "-" else value

    match = re.fullmatch(r"([0-9.]+)(?:\s+\((.*)\))?", field("IP"))
    if not match:
        raise ValueError("IPv4 adresi eksik veya hatalı.")
    mac, vendor = field("MAC"), field("VENDOR")
    if _incomplete(mac):
        mac = ""
    if _incomplete(vendor):
        vendor = ""
    ip = IPv4Address(match[1])
    ports = parse_ports(data.get("OPEN_PORTS", data.get("PORTS")))
    host = data.get("DEEP_JSON" if is_csv else "DEEP_HOST")
    if is_csv and host is not None:
        host = json.loads(host) if host else None
    if host is not None:
        deep.validate_saved_host(host, ip, ports)
    web = json.loads(data.get("WEB_JSON") or "[]") if is_csv else data.get("WEB_SERVICES", [])
    source = field("IDENTITY_SOURCE")
    if source not in SOURCES:
        raise ValueError("Geçersiz kimlik kaynağı.")
    hint = json.loads(data.get("IDENTITY_SUGGESTION_JSON") or "null") if is_csv else data.get("IDENTITY_SUGGESTION")
    return Device(ip, match[2] or field("NAME"), mac, vendor, ports,
                  field("CF"), field("TITLE"), field("SSL/TLS") or field("TLS"), field("LABELS"),
                  field("TECH") or field("TECHNOLOGIES") or field("TECHNOLOGY"), deep_host=host,
                  web_services=WebService.read_many(web),
                  suggestion=Suggestion.read(hint), identity_source=source,
                  identity_id=field("IDENTITY_ID"), identity_reason=field("IDENTITY_REASON"),
                  previous_ip=IPv4Address(data["PREVIOUS_IP"]) if data.get("PREVIOUS_IP") else None)


def csv_rows(stream):
    first = stream.readline().strip()
    if first.lower() in ("sep=;", "sep=,"):
        delimiter = first[-1]
    else:
        delimiter = ";" if ";" in first else ","
        stream.seek(0)
    reader = csv.DictReader(stream, delimiter=delimiter, strict=True)
    headers = [s.upper() for s in reader.fieldnames or []]
    if "IP" not in headers or len(headers) != len(set(headers)):
        raise ValueError("CSV başlığında IP ve benzersiz sütun isimleri gerekli.")
    for row in reader:
        if None in row:
            raise ValueError(f"CSV satırı {reader.line_num} fazla sütun içeriyor.")
        if None in row.values():
            raise ValueError(f"CSV satırı {reader.line_num} eksik sütun içeriyor.")
        yield {k.upper(): v for k, v in row.items()}


def csv_workspace(path):
    """Only inspect first-row metadata for the automatic report picker."""
    with path.open(encoding="utf-8-sig", newline="") as stream:
        old_limit = csv.field_size_limit(sys.maxsize)
        try:
            raw = next(csv_rows(stream), {}).get("SCAN_INTEGRITY_JSON")
            return Integrity.read(json.loads(raw) if raw else None).workspace
        except csv.Error as exc:
            raise ValueError("CSV okunamadı.") from exc
        finally:
            csv.field_size_limit(old_limit)


def load(path):
    path = Path(path).expanduser()
    is_csv = path.suffix.lower() == ".csv"
    if not is_csv and path.suffix.lower() != ".json":
        raise ValueError("Bir CSV veya JSON envanteri seçin.")
    if not path.is_file():
        raise ValueError("Dosya bulunamadı.")
    devices = {}
    profile = None
    metrics = None
    scan_info = None
    health = None
    route = None
    unconfirmed = []
    settings = None
    integrity = None
    timeline = None
    try:
        stream = path.open(encoding="utf-8-sig", newline="")
    except PermissionError:
        raise ValueError(f"Dosya okunamıyor: izin yok. sudo ile kaydedilmişse sahipliğini "
                         f"kullanıcıya verin: sudo chown $USER '{path}'") from None
    with stream:
        if is_csv:
            rows = csv_rows(stream)
            # Per-device detail may exceed the csv module's 128 KiB default.
            old_limit = csv.field_size_limit(sys.maxsize)
        else:
            rows = json.load(stream)
            if isinstance(rows, dict):
                timeline = Timeline.read(rows.get("device_history"))
                integrity = Integrity.read(rows.get("scan_integrity"))
                profile = PortScope.read(rows.get("tcp_scope"))
                metrics = ScanMetrics.read(rows.get("scan_metrics"))
                scan_info = ScanInfo.read(rows.get("scan_info"))
                health = NetworkHealth.read(rows.get("network_health"))
                route = Route.read(rows.get("route"))
                unconfirmed = rows.get("unconfirmed_hosts", [])
                if "speed_profile" in rows or "timeout_limits" in rows:
                    settings = DeepSettings(rows.get("speed_profile"), rows.get("timeout_limits"))
                rows = rows.get("devices")
            if not isinstance(rows, list):
                raise ValueError("JSON içinde cihaz listesi gerekli.")
        try:
            for index, row in enumerate(rows, 1):
                try:
                    if is_csv and row.get("SCAN_INFO_JSON"):
                        if index != 1:
                            raise ValueError("Yinelenen tarama kimliği.")
                        scan_info = ScanInfo.read(json.loads(row["SCAN_INFO_JSON"]))
                    if is_csv and row.get("NETWORK_HEALTH_JSON"):
                        if index != 1:
                            raise ValueError("Yinelenen ağ sağlığı kaydı.")
                        health = NetworkHealth.read(json.loads(row["NETWORK_HEALTH_JSON"]))
                    if is_csv and row.get("DEVICE_HISTORY_JSON"):
                        if index != 1:
                            raise ValueError("Yinelenen cihaz geçmişi.")
                        timeline = Timeline.read(json.loads(row["DEVICE_HISTORY_JSON"]))
                    if is_csv and row.get("SCAN_INTEGRITY_JSON"):
                        if index != 1:
                            raise ValueError("Yinelenen tarama bütünlüğü.")
                        integrity = Integrity.read(json.loads(row["SCAN_INTEGRITY_JSON"]))
                    if is_csv and any(k in row for k in DEEP_FIELDS):
                        flag = row.get("TIMEOUT_LIMITS")
                        if flag not in ("0", "1"):
                            raise ValueError("Geçersiz süre sınırı.")
                        current = DeepSettings(row.get("SPEED_PROFILE"), flag == "1")
                        if settings and settings != current:
                            raise ValueError("Raporda farklı derin tarama ayarları var.")
                        settings = current
                    if is_csv and row.get("NMAP_UNCONFIRMED_JSON"):
                        if index != 1:
                            raise ValueError("Yinelenen Nmap durum özeti.")
                        unconfirmed = json.loads(row["NMAP_UNCONFIRMED_JSON"])
                    if is_csv and "ROUTE_JSON" in row:
                        current = Route.read(json.loads(row["ROUTE_JSON"]))
                        if current is None or (route is not None and current != route):
                            raise ValueError("Raporda eksik veya farklı rota bilgisi var.")
                        route = current
                    if is_csv and any(key in row for key in METRIC_FIELDS):
                        duration, traffic, ping, packets, sent = (row.get(key) for key in METRIC_FIELDS)
                        current = ScanMetrics(int(duration or ""),
                                              None if traffic == "Ölçülemedi" else int(traffic or ""),
                                              int(ping) if ping else None, int(packets) if packets else None,
                                              int(sent) if sent else None)
                        if metrics is not None and current != metrics:
                            raise ValueError("Raporda farklı tarama ölçümleri var.")
                        metrics = current
                    if is_csv and any(key in row for key in SCOPE_FIELDS):
                        mode, ports = (row.get(key) for key in SCOPE_FIELDS)
                        if profile is None:
                            profile = PortScope(mode, ports)
                        elif (mode, ports) != (profile.mode, profile.ports):
                            raise ValueError("Raporda farklı TCP kapsamları var.")
                    # Empty inventories have a single metadata-only row.
                    if (is_csv and index == 1 and (scan_info or profile or metrics or route or health or unconfirmed or settings or integrity)
                            and not any(v for k, v in row.items()
                                        if k not in SCAN_FIELDS + SCOPE_FIELDS + METRIC_FIELDS + HEALTH_FIELDS + ROUTE_FIELDS + UNCONFIRMED_FIELDS + DEEP_FIELDS + INTEGRITY_FIELDS + HISTORY_FIELDS)):
                        continue
                    device = from_row(row, is_csv)
                    if is_noise(row, device):
                        continue
                    if device.ip in devices:
                        raise ValueError(f"Yinelenen adres {device.ip}")
                    devices[device.ip] = device
                except ValueError as exc:
                    raise ValueError(f"Kayıt {index} · {exc}") from exc
        except csv.Error as exc:
            raise ValueError(f"CSV okunamadı · {exc}") from exc
        finally:
            if is_csv:
                csv.field_size_limit(old_limit)
    if not isinstance(unconfirmed, list):
        raise ValueError("Doğrulanamayan adresler liste olmalı.")
    for host in unconfirmed:
        if not isinstance(host, dict) or not isinstance(host.get("ip"), str):
            raise ValueError("Geçersiz Nmap adresi.")
        deep.validate_saved_host(host, IPv4Address(host["ip"]), None if host.get("timed_out") else ())
    return Inventory((devices[ip] for ip in sorted(devices)), profile, metrics, route,
                     scan_info=scan_info, health=health, unconfirmed=unconfirmed, deep_settings=settings, integrity=integrity, timeline=timeline)


def os_cells(device):
    matches = os_matches(device.deep_host)
    if not matches:
        return [""] * len(OS_FIELDS)
    best = matches[0]
    return [safe_cell(clean(str(best.get(key) if best.get(key) is not None else "")))
            for key in ("name", "accuracy", "family", "vendor", "type", "osgen")]


def record(device):
    data = dict(ip=str(device.ip), name=device.name, mac=device.mac, vendor=device.vendor,
                ports=list(device.ports), cf=device.confidence, title=device.title,
                tls=device.tls, labels=device.labels, tech=device.tech)
    if device.identity_source:
        data.update(identity_source=device.identity_source, identity_id=device.identity_id,
                    identity_reason=device.identity_reason)
    if device.suggestion:
        data["identity_suggestion"] = device.suggestion.record()
    if device.deep_host is not None:
        data["deep_host"] = device.deep_host
    if device.web_services:
        data["web_services"] = [s.record() for s in device.web_services]
    if not reachability.is_report([device]):
        data["possible_roles"] = classify(device)
    return data


def save(folder, fmt, devices, network=None, *, script=False):
    folder = Path(folder).expanduser()
    if fmt in FORMATS and not folder.is_dir() and folder == default_folder():
        _prepare_default_folder(folder)
    if fmt not in FORMATS or not folder.is_dir():
        raise ValueError("Geçerli bir klasör ve rapor biçimi seçin.")
    label = str(network) if network else "Tüm kayıtlar"
    profile = getattr(devices, "port_scope", None)
    metrics = getattr(devices, "metrics", None)
    scan_info = getattr(devices, "scan_info", None)
    health = getattr(devices, "health", None)
    route = getattr(devices, "route", None)
    unconfirmed = getattr(devices, "unconfirmed", ())
    settings = getattr(devices, "deep_settings", None)
    timeline = getattr(devices, "timeline", None)
    integrity = None if reachability.is_report(devices) else Integrity.of(devices).record(devices)
    moves = previous_addresses(devices)
    total = sum(len(d.ports) for d in devices)
    prefix = ("host-avcisi-betik-" if script else "host-avcisi-") + datetime.now().strftime("%Y%m%d-%H%M%S-")
    encoding = "utf-8-sig" if fmt == "CSV" else "utf-8"
    fd, name = tempfile.mkstemp(prefix=prefix, suffix="." + fmt.lower(), dir=str(folder))
    try:
        with os.fdopen(fd, "w", encoding=encoding, newline="") as out:
            if fmt == "CSV":
                out.write("sep=;\r\n")
                writer = csv.writer(out, delimiter=";", quoting=csv.QUOTE_ALL)
                has_details = any(d.deep_host is not None for d in devices)
                columns = FIELDS + (("DEEP_JSON",) if has_details else ())
                has_os = any("os" in (d.deep_host or {}) for d in devices)
                if has_os:
                    columns += OS_FIELDS
                has_web = any(d.web_services for d in devices)
                if has_web:
                    columns += ("HTTP_STATUS", "WEB_JSON")
                include_roles = bool(devices) and not reachability.is_report(devices)
                if include_roles:
                    columns += ("POSSIBLE_ROLES",)
                if moves:
                    columns += ("PREVIOUS_IP",)
                has_hints = any(d.suggestion for d in devices)
                if has_hints:
                    columns += ("IDENTITY_SUGGESTION_JSON",)
                has_identity = any(d.identity_source for d in devices)
                if has_identity:
                    columns += ("IDENTITY_SOURCE", "IDENTITY_ID", "IDENTITY_REASON")
                metadata = []
                if route:
                    metadata.append(json.dumps(route.record(), separators=(",", ":")))
                if metrics:
                    traffic = metrics.traffic_bytes
                    metadata.extend([metrics.duration_ms, "Ölçülemedi" if traffic is None else traffic,
                                     metrics.ping_payload_sent_bytes, metrics.nmap_raw_sent_packets,
                                     metrics.nmap_raw_sent_bytes])
                if profile:
                    metadata.extend([profile.mode, profile.ports])
                if settings:
                    metadata.extend([settings.speed_profile, int(settings.timeout_limits)])
                repeated = len(metadata)
                if scan_info:
                    metadata.append(json.dumps(scan_info.record(), ensure_ascii=False, separators=(",", ":")))
                if health:
                    metadata.append(json.dumps(health.record(), separators=(",", ":")))
                if timeline:
                    metadata.append(json.dumps(timeline.record(), ensure_ascii=False, separators=(",", ":")))
                if integrity:
                    metadata.append(json.dumps(integrity, separators=(",", ":")))
                if unconfirmed:
                    metadata.append(json.dumps(unconfirmed, ensure_ascii=False, separators=(",", ":")))
                writer.writerow(columns + (ROUTE_FIELDS if route else ()) + (METRIC_FIELDS if metrics else ())
                                + (SCOPE_FIELDS if profile else ()) + (DEEP_FIELDS if settings else ())
                                + (SCAN_FIELDS if scan_info else ())
                                + (HEALTH_FIELDS if health else ())
                                + (HISTORY_FIELDS if timeline else ())
                                + (INTEGRITY_FIELDS if integrity else ())
                                + (UNCONFIRMED_FIELDS if unconfirmed else ()))
                if metadata and not devices:
                    writer.writerow([""] * len(columns) + metadata)
                for device in devices:
                    row = [safe_cell(c) for c in cells(device)]
                    if has_details:
                        row.append(json.dumps(device.deep_host, ensure_ascii=False,
                                              separators=(",", ":")) if device.deep_host else "")
                    if has_os:
                        row.extend(os_cells(device))
                    if has_web:
                        row.append(" · ".join(f"{s.port} → {s.status_code or '—'}" for s in device.web_services))
                        row.append(json.dumps([s.record() for s in device.web_services], ensure_ascii=False,
                                              separators=(",", ":")) if device.web_services else "")
                    if include_roles:
                        row.append(" · ".join(classify(device)))
                    if moves:
                        row.append(str(moves.get(device.ip, "")))
                    if has_hints:
                        row.append(json.dumps(device.suggestion.record(), ensure_ascii=False,
                                              separators=(",", ":")) if device.suggestion else "")
                    if has_identity:
                        row.extend(map(safe_cell, (device.identity_source, device.identity_id, device.identity_reason)))
                    writer.writerow(row + metadata)
                    metadata[repeated:] = [""] * (len(metadata) - repeated)
            elif fmt == "JSON":
                data = dict(scope=label, devices=[record(d) for d in devices])
                for device, row in zip(devices, data["devices"]):
                    if device.ip in moves:
                        row["previous_ip"] = str(moves[device.ip])
                if timeline:
                    data["device_history"] = timeline.record()
                if integrity:
                    data["scan_integrity"] = integrity
                if settings:
                    data.update(speed_profile=settings.speed_profile, timeout_limits=settings.timeout_limits)
                if unconfirmed:
                    data["unconfirmed_hosts"] = unconfirmed
                if scan_info:
                    data["scan_info"] = scan_info.record()
                if health:
                    data["network_health"] = health.record()
                if route:
                    data["route"] = route.record()
                if metrics:
                    data["scan_metrics"] = metrics.record()
                if profile:
                    data["tcp_scope"] = profile.record()
                if reachability.is_report(devices):
                    data["ping"] = dict(zip(("replied", "unanswered", "errors"), reachability.counts(devices)))
                else:
                    data["service_count"] = total
                json.dump(data, out, ensure_ascii=False, indent=2)
            else:
                write_html(out, devices, label, total)
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise
    path = Path(name)
    try:
        restore_owner(path)
    except OSError as exc:
        # Keep the completed report private even if its owner could not be changed.
        raise OSError(f"Rapor yazıldı ancak sahipliği devredilemedi. Dosya yalnızca "
                      f"sahibine açık kaldı · {path} · {exc}") from exc
    return path
