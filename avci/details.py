"""Structured presentation of everything we know about a discovered device."""
import re
from typing import Dict, List

from .model import clean

# Common services for the ports this tool reports. These are hints, not proof:
# a banner or TLS certificate is still needed to confirm the actual service.
PORT_SERVICES: Dict[int, str] = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 111: "rpcbind", 135: "MSRPC", 139: "NetBIOS", 161: "SNMP",
    443: "HTTPS", 445: "SMB", 554: "RTSP", 623: "IPMI", 902: "VMware ESXi",
    903: "VMware ESXi", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL",
    1521: "Oracle", 1723: "PPTP", 1883: "MQTT", 2049: "NFS",
    2375: "Docker (HTTP)", 2376: "Docker (TLS)", 3000: "Grafana / HTTP",
    3306: "MySQL", 3389: "RDP", 4443: "HTTPS", 5000: "HTTP / AirPlay",
    5001: "HTTPS / AirPlay", 5060: "SIP", 5432: "PostgreSQL",
    5480: "vCenter Web", 5900: "VNC", 5985: "WinRM (HTTP)",
    5986: "WinRM (HTTPS)", 6161: "Veeam", 6379: "Redis",
    6881: "BitTorrent", 7547: "TR-069", 8000: "HTTP", 8006: "Proxmox Web",
    8080: "HTTP", 8081: "HTTP", 8123: "Home Assistant", 8443: "HTTPS",
    8888: "HTTP", 9090: "Prometheus", 9100: "Printer / JetDirect",
    9200: "Elasticsearch", 9443: "HTTPS", 10000: "Webmin / HTTP",
    11211: "Memcached", 17988: "HPE iLO", 17990: "HPE iLO",
    27017: "MongoDB", 32400: "Plex",
}

# The same scheme choice the script uses when it feeds ports to httpx.
WEB_PORTS: Dict[int, str] = {
    80: "http", 443: "https", 3000: "http", 5000: "http", 5001: "https",
    5480: "https", 5986: "http", 8006: "http", 8080: "http", 8081: "http",
    8443: "https", 9443: "https", 10000: "http", 17988: "https", 17990: "https",
}


def service_for(port: int) -> str:
    return PORT_SERVICES.get(port, "Bilinmeyen servis")


def web_url(ip, port: int) -> str:
    scheme = WEB_PORTS.get(port)
    if not scheme:
        return ""
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        return f"{scheme}://{ip}"
    return f"{scheme}://{ip}:{port}"


def web_urls(device) -> List[str]:
    return [web_url(device.ip, port) for port in device.ports if port in WEB_PORTS]


def confidence_label(value: str) -> str:
    value = str(value or "").strip()
    if not value:
        return "—"
    try:
        score = int(value)
    except ValueError:
        return value
    rating = "Yüksek" if score >= 80 else "Orta" if score >= 50 else "Düşük"
    return f"{score} / 100  ·  {rating}"


def port_labels(ports, hostname="") -> str:
    """Category labels with emojis for deep-scan ports, matching the script."""
    present = set(ports)
    labels = []

    def add(emoji, name):
        tag = f"{emoji} {name}"
        if tag not in labels:
            labels.append(tag)

    if present & {17988, 17990}:
        add("🛠️", "iLO")
    if 623 in present:
        add("🔧", "IPMI")
    if present & {902, 903} and 443 in present:
        add("☁️", "ESXi")
    if 5480 in present and 443 in present:
        add("⚙️", "vCenter")
    if 8006 in present:
        add("💎", "Proxmox")
    if 3389 in present:
        add("🖥️", "RDP")
    if present & {5985, 5986}:
        add("📜", "WinRM")
    if 22 in present:
        add("🔐", "SSH")
    if 23 in present:
        add("📟", "Telnet")
    if 161 in present:
        add("📡", "SNMP")
    if present & {1433, 1521, 3306, 5432, 6379, 27017}:
        add("🗄️", "DB")
    if present & {2375, 2376}:
        add("🐳", "Docker")
    if 3000 in present:
        add("📊", "Grafana")
    if present & {9100, 9090}:
        add("📈", "Prom")
    if present & {80, 443, 8080, 8081, 8443}:
        add("🌐", "WEB")
    if present & {445, 139}:
        add("📁", "SMB")
    if 6161 in present:
        add("🎒", "Veeam")
    if present & {5000, 5001}:
        add("📦", "NAS")
    if 8123 in present:
        add("🏠", "HomeAsst")
    host = clean(hostname or "").lower()
    if host:
        tokens = {token for token in re.split(r"[^a-z0-9]+", host) if token}

        def has_any(words):
            return bool(tokens & set(words)) or any(word in host for word in words)

        if has_any(("nas", "storage", "synology", "qnap", "truenas")):
            add("🗃️", "Storage")
        if has_any(("printer", "print", "epson", "canon", "brother", "xerox")):
            add("🖨️", "Printer")
        if has_any(("cam", "camera", "kamera", "ipcam", "nvr", "dvr")):
            add("📹", "CCTV")
        if has_any(("router", "gateway", "firewall", "switch", "wifi", "unifi", "pfsense", "opnsense")):
            add("🔌", "Network")
        if has_any(("ilo", "idrac", "ipmi", "bmc", "cimc", "xcc")):
            add("🛠️", "Management")
        if has_any(("esxi", "vcenter", "proxmox", "hyperv", "pve")):
            add("🧊", "Virt")
        if has_any(("apple", "iphone", "ipad", "macbook", "imac", "airplay")):
            add("🍎", "Apple")
        if has_any(("mail", "smtp", "imap", "exchange")):
            add("📧", "Mail")
        if has_any(("dns", "pihole", "pi-hole")):
            add("🕳️", "DNS")
        if has_any(("homeassistant", "hass")):
            add("🏠", "HomeAssistant")
        if tokens & {"www", "web", "nginx", "apache", "http", "https"}:
            add("🌐", "WEB")
        if has_any(("mysql", "postgres", "postgresql", "mssql", "redis", "mongo", "mongodb")):
            add("🗄️", "DB")
    return ", ".join(labels)


def device_sections(device):
    """Return [(heading, [(label, value), ...]), ...] for the detail dialog."""
    tags = [tag.strip() for tag in (device.labels or "").split(",") if tag.strip()]
    identity = [
        ("IP adresi", str(device.ip)),
        ("Cihaz adı", device.name or "—"),
        ("MAC adresi", device.mac or "—"),
        ("Üretici", device.vendor or "—"),
        ("Güven puanı", confidence_label(device.confidence)),
    ]
    ports = []
    for port in device.ports:
        service = service_for(port)
        url = web_url(device.ip, port)
        ports.append((f"{port}/tcp", f"{service}  ·  {url}" if url else service))
    if not ports:
        ports = [("", "Açık port bilgisi yok.")]
    urls = web_urls(device)
    web = [
        ("Web adresleri", "  ·  ".join(urls) if urls else "—"),
        ("Web başlığı", device.title or "—"),
        ("TLS sertifikası", device.tls or "—"),
        ("Teknolojiler", device.tech or "—"),
    ]
    return [
        ("CİHAZ", identity),
        ("ETİKETLER", [("Etiketler", "  ·  ".join(tags) if tags else "—")]),
        (f"AÇIK PORTLAR / SERVİSLER  ·  {len(device.ports)}", ports),
        ("WEB & TLS", web),
    ]
