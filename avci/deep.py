"""Parse Nmap deep-scan XML into the same device list the normal scan uses."""
from ipaddress import IPv4Address
import json
from pathlib import Path
import re
import xml.etree.ElementTree as ET

from . import details
from .coverage import Inventory, PortScope
from .metrics import ScanMetrics
from .model import Device, clean
from .roles import detail_rows
from .services import hint

DEEP_MARKER = "__HOST_AVCISI_DEEP_JSON__"
ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


def _script_text(element):
    output = element.get("output") or ""
    if output.strip():
        return output
    parts = []
    for child in element.iter("elem"):
        text = clean(child.text or "")
        if text:
            key = child.get("key") or ""
            parts.append(f"{key}: {text}" if key else text)
    return "\n".join(parts)


def parse_xml(xml_text, target):
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        raise ValueError("Nmap XML çıktısı okunamadı.") from None
    hosts = []
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") not in (None, "up"):
            continue
        addresses = host.findall("address")
        ip = next((address.get("addr") for address in addresses
                   if address.get("addrtype") == "ipv4"), None)
        if not ip:
            continue
        mac_address = next((address for address in addresses
                            if address.get("addrtype") == "mac"), None)
        hostname = next((node.get("name") for node in host.findall("./hostnames/hostname")
                         if node.get("name")), "")
        ports = []
        other_ports = []
        for port in host.findall("./ports/port"):
            state = port.find("state")
            if state is None:
                continue
            number = int(port.get("portid") or 0)
            if not 1 <= number <= 65535:
                continue
            observation = {"port": number, "protocol": port.get("protocol") or "tcp",
                           "state": state.get("state") or "unknown", "reason": state.get("reason") or ""}
            if observation["state"] != "open":
                other_ports.append(observation)
                continue
            service = port.find("service")
            scripts = {script.get("id") or "script": _script_text(script)
                       for script in port.findall("script")}
            ports.append({
                **observation,
                "service": (service.get("name") if service is not None else "") or "",
                "product": (service.get("product") if service is not None else "") or "",
                "version": (service.get("version") if service is not None else "") or "",
                "extrainfo": (service.get("extrainfo") if service is not None else "") or "",
                "tunnel": (service.get("tunnel") if service is not None else "") or "",
                "scripts": scripts,
            })
        ports.sort(key=lambda item: (item["port"], item["protocol"]))
        other_ports.sort(key=lambda item: (item["port"], item["protocol"]))
        # Nmap may group ports by state without listing individual numbers.
        groups = []
        for group in host.findall("./ports/extraports"):
            count = int(group.get("count") or 0)
            if count > 0:
                groups.append({"state": group.get("state") or "unknown", "count": count,
                               "reasons": [dict(reason.attrib) for reason in group.findall("extrareasons")]})
        host_scripts = {script.get("id") or "script": _script_text(script)
                        for script in host.findall("./hostscript/script")}
        hosts.append({
            "ip": ip,
            "hostname": hostname,
            "mac": mac_address.get("addr") if mac_address is not None else "",
            "vendor": (mac_address.get("vendor") if mac_address is not None else "") or "",
            "ports": ports,
            "other_ports": other_ports,
            "extra_ports": groups,
            "scripts": host_scripts,
        })
    hosts.sort(key=lambda item: tuple(int(part) for part in item["ip"].split(".")))
    return {"target": str(target), "hosts": hosts}


def report_json(xml_text, target):
    return dump_report(parse_xml(xml_text, target))


def dump_report(report):
    return json.dumps(report, ensure_ascii=False)


def merge_reports(xml_paths, target):
    """Merge per-host deep XML reports into one findings payload."""
    by_ip = {}
    for path in xml_paths:
        raw = Path(path).read_text(encoding="utf-8", errors="replace")
        for host in parse_xml(raw, target)["hosts"]:
            previous = by_ip.get(host["ip"])
            if previous is None or len(host.get("ports", [])) > len(previous.get("ports", [])):
                by_ip[host["ip"]] = host
    hosts = sorted(by_ip.values(), key=lambda item: tuple(int(part) for part in item["ip"].split(".")))
    return {"target": str(target), "hosts": hosts}


def parse_payload(output):
    text = ANSI.sub("", output or "").replace("\r", "\n")
    index = text.rfind(DEEP_MARKER)
    if index < 0:
        raise ValueError("Derin tarama yapılandırılmış çıktı üretmedi.")
    raw = text[index + len(DEEP_MARKER):].lstrip()
    try:
        data, _end = json.JSONDecoder().raw_decode(raw)
    except json.JSONDecodeError:
        raise ValueError("Derin tarama çıktısı geçerli JSON değil.") from None
    if not isinstance(data, dict) or not isinstance(data.get("hosts"), list):
        raise ValueError("Derin tarama çıktısında cihaz listesi yok.")
    return data


def _script_for(host, script_id):
    if script_id in host.get("scripts", {}):
        return host["scripts"][script_id]
    for port in host.get("ports", []):
        if script_id in port.get("scripts", {}):
            return port["scripts"][script_id]
    return ""


def http_title(host):
    value = clean(_script_for(host, "http-title"))
    return re.sub(r"^http-title:\s*", "", value, flags=re.I)


def certificate_cn(host):
    value = _script_for(host, "ssl-cert")
    for pattern in (r"commonName\s*[=:]\s*([^\s,;/]+)", r"\bCN\s*=\s*([^\s,;/]+)"):
        match = re.search(pattern, value, flags=re.I)
        if match:
            return clean(match.group(1))
    lines = [clean(line) for line in value.splitlines() if clean(line)]
    return lines[0] if lines else ""


def technology(host):
    values = []
    for port in host.get("ports", []):
        for value in (port.get("product") or "",
                      port.get("scripts", {}).get("http-server-header") or ""):
            value = clean(value)
            if value and value not in values:
                values.append(value)
    return ", ".join(values)


def devices_from_report(report):
    devices = []
    unconfirmed = []
    for host in report.get("hosts", []):
        try:
            ip = IPv4Address(str(host.get("ip", "")))
        except ValueError:
            continue
        ports = tuple(sorted({int(port["port"]) for port in host.get("ports", [])
                              if int(port.get("port", 0)) > 0}))
        name = clean(host.get("hostname") or "")
        mac_address = clean(host.get("mac") or "")
        vendor = clean(host.get("vendor") or "")
        # With -Pn even an address with no replies can have a filtered port summary.
        if not (ports or mac_address or name):
            states = host.get("other_ports", []) + host.get("extra_ports", [])
            if states and not any(s["state"] in ("closed", "unfiltered") for s in states):
                unconfirmed.append(host)
                continue
            if not states:
                continue
        labels = details.port_labels(ports, name)
        devices.append(Device(
            ip,
            name,
            mac_address,
            vendor,
            ports,
            "",
            http_title(host),
            certificate_cn(host),
            labels,
            technology(host),
            deep_host=host,
        ))
    return Inventory(sorted(devices, key=lambda device: device.ip), PortScope.read(report.get("tcp_scope")),
                     ScanMetrics.read(report.get("scan_metrics")), unconfirmed=unconfirmed)


def hosts_by_ip(report):
    return {str(host.get("ip")): host for host in report.get("hosts", [])}


def validate_saved_host(host, ip, ports):
    """Validate imported detail before the UI replaces the current inventory."""
    def valid_scripts(scripts):
        return isinstance(scripts, dict) and all(isinstance(v, str) for v in scripts.values())

    if (not isinstance(host, dict) or host.get("ip") != str(ip)
            or not isinstance(host.get("ports"), list)
            or not valid_scripts(host.get("scripts", {}))):
        raise ValueError("Derin raporun cihaz bilgisi geçersiz.")
    numbers = set()
    for item in host["ports"]:
        if (not isinstance(item, dict) or type(item.get("port")) is not int
                or not valid_scripts(item.get("scripts", {}))
                or any(not isinstance(item.get(k, ""), str)
                       for k in ("protocol", "service", "product", "version", "extrainfo", "tunnel"))):
            raise ValueError("Derin raporun servis bilgisi geçersiz.")
        if item.get("state", "open") != "open":
            raise ValueError("Açık port listesinde farklı bir durum var.")
        numbers.add(item["port"])
    if numbers != set(ports):
        raise ValueError("Derin rapor ile cihazın port listesi uyuşmuyor.")
    other, groups = host.get("other_ports", []), host.get("extra_ports", [])
    if not isinstance(other, list) or not isinstance(groups, list):
        raise ValueError("Geçersiz Nmap port durumları.")
    for item in other:
        if (not isinstance(item, dict) or type(item.get("port")) is not int
                or not 1 <= item["port"] <= 65535 or item["port"] in numbers
                or not isinstance(item.get("state"), str) or item["state"] == "open"
                or not isinstance(item.get("protocol"), str) or not isinstance(item.get("reason", ""), str)):
            raise ValueError("Geçersiz Nmap port durumu.")
    for group in groups:
        if (not isinstance(group, dict) or type(group.get("count")) is not int or group["count"] <= 0
                or not isinstance(group.get("state"), str) or not isinstance(group.get("reasons"), list)
                or any(not isinstance(r, dict) or not all(isinstance(v, str) for v in r.values())
                       for r in group["reasons"])):
            raise ValueError("Geçersiz Nmap durum özeti.")
    return host


def _service_value(port, url):
    bits = []
    service = clean(port.get("service") or "").lower()
    if service and service != "unknown":
        bits.append(service)
    elif not clean(port.get("product")) and clean(port.get("protocol") or "tcp").lower() == "tcp":
        bits.append("Olası · " + hint(port["port"]))
    product = clean(" ".join(part for part in (port.get("product"), port.get("version")) if part))
    if product:
        bits.append(product)
    extra = clean(port.get("extrainfo") or "")
    if extra:
        bits.append(f"({extra})")
    if url:
        bits.append(url)
    return "  ·  ".join(bits) or "Bilinmeyen servis"


def deep_device_sections(host, device, *, full_scripts=False):
    """Return structured detail sections including deep service fingerprints."""
    tags = [tag.strip() for tag in (device.labels or "").split(",") if tag.strip()]
    identity = [
        ("IP adresi", str(device.ip)),
        ("Cihaz adı", device.name or "—"),
        ("MAC adresi", device.mac or "—"),
        ("Üretici", device.vendor or "—"),
        ("Tarama", "Derin · nmap -sS -sV + HTTP/TLS/banner/SSH betikleri"),
    ]
    ports = []
    for port in host.get("ports", []):
        protocol = clean(port.get("protocol") or "tcp").lower()
        url = details.web_url(device.ip, port["port"]) if protocol == "tcp" else ""
        value = _service_value(port, url)
        ports.append((f"{port['port']}/{protocol}", value))
    if not ports:
        ports = [("", "Açık port bilgisi yok.")]
    urls = details.web_urls(device)
    web = [
        ("Web adresleri", "  ·  ".join(urls) if urls else "—"),
        ("Web başlığı", device.title or "—"),
        ("TLS sertifikası", device.tls or "—"),
        ("Teknolojiler", device.tech or "—"),
    ]
    def script_text(output):
        if full_scripts:
            return "\n".join(clean(line) for line in output.splitlines()).strip()
        return clean(output)[:180]

    scripts = []
    for script_id, output in host.get("scripts", {}).items():
        value = script_text(output)
        if value:
            scripts.append((clean(script_id), value))
    for port in host.get("ports", []):
        for script_id, output in port.get("scripts", {}).items():
            if not full_scripts and script_id in ("http-title", "ssl-cert"):
                continue
            value = script_text(output)
            if value:
                scripts.append((f"{port['port']} {clean(script_id)}", value))
    sections = [
        ("CİHAZ", identity),
        ("ETİKETLER", [("Etiketler", "  ·  ".join(tags) if tags else "—"), *detail_rows(device)]),
        (f"AÇIK PORTLAR / SERVİSLER  ·  {len(device.ports)}", ports),
        ("WEB & TLS", web),
    ]
    if scripts:
        sections.append(("BETİK ÇIKTILARI", scripts))
    states = state_rows(host)
    if states:
        sections.append(("DİĞER PORT DURUMLARI · NMAP", states))
    sections.extend(details.web_sections(device))
    return sections


def state_rows(host):
    states = []
    for item in host.get("other_ports", []):
        text = " · ".join(filter(None, (clean(item["state"]), clean(item.get("reason")))))
        states.append((f"{item['port']}/{clean(item['protocol'])}", text))
    for group in host.get("extra_ports", []):
        reasons = [" · ".join(clean(r.get(k)) for k in ("reason", "count", "proto", "ports") if r.get(k))
                   for r in group["reasons"]]
        text = " · ".join(filter(None, [clean(group["state"]), *reasons]))
        states.append((f"{group['count']} port (toplu)", text))
    return states


def unconfirmed_rows(devices):
    for host in getattr(devices, "unconfirmed", ()):
        for port, state in state_rows(host):
            yield host["ip"], f"{port} · {state}"
