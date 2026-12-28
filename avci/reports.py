"""File adapters for the original CSV schema and the new structured reports."""
import csv
from datetime import datetime
from html import escape
from ipaddress import IPv4Address
import json
from pathlib import Path
import pwd
import re
import tempfile
import os

from . import reachability
from .model import Device, clean, parse_ports

FIELDS = ("IP", "MAC", "VENDOR", "OPEN_PORTS", "CF", "TITLE", "SSL/TLS", "LABELS", "TECH")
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
    try:
        os.chown(path, *owner)
    except OSError:
        try:
            Path(path).chmod(0o644)
        except OSError:
            pass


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
        or device.title or device.tls or device.labels)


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
    return Device(IPv4Address(match[1]), match[2] or field("NAME"), mac,
                  vendor, parse_ports(data.get("OPEN_PORTS", data.get("PORTS"))),
                  field("CF"), field("TITLE"), field("SSL/TLS") or field("TLS"), field("LABELS"),
                  field("TECH") or field("TECHNOLOGIES") or field("TECHNOLOGY"))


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
        if None in row.values():
            raise ValueError(f"CSV satırı {reader.line_num} eksik sütun içeriyor.")
        yield row


def load(path):
    path = Path(path).expanduser()
    is_csv = path.suffix.lower() == ".csv"
    if not is_csv and path.suffix.lower() != ".json":
        raise ValueError("Bir CSV veya JSON envanteri seçin.")
    if not path.is_file():
        raise ValueError("Dosya bulunamadı.")
    devices = {}
    try:
        stream = path.open(encoding="utf-8-sig", newline="")
    except PermissionError:
        raise ValueError(f"Dosya okunamıyor: izin yok. sudo ile kaydedilmişse sahipliğini "
                         f"kullanıcıya verin: sudo chown $USER '{path}'") from None
    with stream:
        if is_csv:
            rows = csv_rows(stream)
        else:
            rows = json.load(stream)
            if isinstance(rows, dict):
                rows = rows.get("devices")
            if not isinstance(rows, list):
                raise ValueError("JSON içinde cihaz listesi gerekli.")
        try:
            for index, row in enumerate(rows, 1):
                try:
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
    return [devices[ip] for ip in sorted(devices)]


def record(device):
    return dict(ip=str(device.ip), name=device.name, mac=device.mac, vendor=device.vendor,
                ports=list(device.ports), cf=device.confidence, title=device.title,
                tls=device.tls, labels=device.labels, tech=device.tech)


def write_html(out, devices, network, services):
    out.write("""<!doctype html><html lang="tr"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Host Avcısı · Envanter</title><style>
body{background:#101923;color:#ecf2f6;font:15px system-ui;margin:5%}
h1,th{color:#64decd}table{border-collapse:collapse;width:100%}
th,td{text-align:left;border-bottom:1px solid #314351;padding:12px 8px}
td{overflow-wrap:anywhere}div{overflow:auto}tr:hover{background:#182936}
</style><h1>Host Avcısı</h1>""")
    if reachability.is_report(devices):
        out.write(f"<p>{escape(network)} · {reachability.summary(devices)}</p>")
        out.write("<div><table><thead><tr><th>IP</th><th>Ping sonucu</th></tr></thead><tbody>")
        for device in devices:
            out.write(f"<tr><td>{device.ip}</td><td>{escape(device.labels.removeprefix('Ping · '))}</td></tr>")
        out.write("</tbody></table></div></html>")
        return
    out.write(f"<p>{escape(network)} · {len(devices)} cihaz · {services} açık port</p>")
    out.write("<div><table><thead><tr>" + "".join(f"<th>{h}</th>" for h in FIELDS))
    out.write("</tr></thead><tbody>")
    for device in devices:
        out.write("<tr>" + "".join(f"<td>{escape(c)}</td>" for c in cells(device)) + "</tr>")
    out.write("</tbody></table></div></html>")


def save(folder, fmt, devices, network=None, *, script=False):
    folder = Path(folder).expanduser()
    if fmt not in FORMATS or not folder.is_dir():
        raise ValueError("Geçerli bir klasör ve rapor biçimi seçin.")
    label = str(network) if network else "Tüm kayıtlar"
    total = sum(len(d.ports) for d in devices)
    prefix = ("host-avcisi-betik-" if script else "host-avcisi-") + datetime.now().strftime("%Y%m%d-%H%M%S-")
    encoding = "utf-8-sig" if fmt == "CSV" else "utf-8"
    fd, name = tempfile.mkstemp(prefix=prefix, suffix="." + fmt.lower(), dir=str(folder))
    try:
        with os.fdopen(fd, "w", encoding=encoding, newline="") as out:
            if fmt == "CSV":
                out.write("sep=;\r\n")
                writer = csv.writer(out, delimiter=";", quoting=csv.QUOTE_ALL)
                writer.writerow(FIELDS)
                writer.writerows([safe_cell(c) for c in cells(d)] for d in devices)
            elif fmt == "JSON":
                data = dict(scope=label, devices=[record(d) for d in devices])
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
    restore_owner(path)
    return path
