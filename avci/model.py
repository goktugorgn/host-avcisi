"""Pure IPv4 scope, inventory and comparison logic."""
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network
from typing import Optional, Tuple
import re
import unicodedata


def clean(value):
    """Keep terminal controls, line breaks and bidi overrides out of display data."""
    text = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", str(value or ""))
    return " ".join("".join(
        " " if unicodedata.category(c).startswith("C") else c for c in text
    ).split())


def scope(address, mask=""):
    address, mask = address.strip(), mask.strip()
    if not address:
        if mask:
            raise ValueError("Önce bir IPv4 adresi girin.")
        return None
    if "/" in address:
        if mask:
            raise ValueError("Alt ağı IP ile birlikte veya ayrı alanda bir kez girin.")
        address, mask = address.split("/", 1)
        if not mask or "/" in mask:
            raise ValueError("Eğik çizgiden sonra 0–32 arası bir değer girin.")
    try:
        ip = IPv4Address(address)
    except ValueError:
        raise ValueError("Geçersiz IPv4 adresi. Örnek 192.168.1.10") from None
    mask = mask or "32"
    if mask.startswith("/"):
        mask = mask[1:]
    try:
        network = IPv4Network((ip, mask), strict=False)
        if "." in mask and str(network.netmask) != mask:
            raise ValueError
        return network
    except ValueError:
        raise ValueError("Geçersiz alt ağ. 0–32 veya 255.255.255.0 biçimini kullanın.") from None


def address_range(network):
    # No enumeration, even for /0. Both addresses of a /31 are usable.
    offset = int(network.prefixlen < 31)
    return (network.network_address + offset, network.broadcast_address - offset,
            network.num_addresses - 2 * offset)


def parse_ports(value):
    if isinstance(value, list):
        value = ",".join(map(str, value))
    if value is None or str(value).strip() in ("", "-"):
        return ()
    try:
        fields = [p.strip() for p in str(value).split(",")]
        if any(not re.fullmatch(r"[0-9]+", p) for p in fields):
            raise ValueError
        ports = {int(p) for p in fields}
        if min(ports) < 1 or max(ports) > 65535:
            raise ValueError
    except ValueError:
        raise ValueError("Portlar 1–65535 arasında, virgülle ayrılmış sayılar olmalı.") from None
    return tuple(sorted(ports))


@dataclass(frozen=True)
class Device:
    ip: IPv4Address
    name: str = ""
    mac: str = ""
    vendor: str = ""
    ports: Tuple[int, ...] = ()
    confidence: str = ""
    title: str = ""
    tls: str = ""
    labels: str = ""
    tech: str = ""
    # Keep the original detail with its row without changing inventory comparisons.
    deep_host: Optional[dict] = field(default=None, compare=False, repr=False)

    @property
    def display_ip(self):
        return f"{self.ip} ({self.name})" if self.name else str(self.ip)

    @property
    def services(self):
        return ",".join(map(str, self.ports))


@dataclass(frozen=True)
class Change:
    status: str
    old: Optional[Device]
    new: Optional[Device]

    @property
    def ip(self):
        return (self.new or self.old).ip


def select(devices, network):
    return sorted((d for d in devices if network is None or d.ip in network), key=lambda d: d.ip)


def compare(previous, current):
    before = {d.ip: d for d in previous}
    after = {d.ip: d for d in current}
    changes = []
    for ip in sorted(before.keys() | after.keys()):
        if before.get(ip) != after.get(ip):
            status = "Eklendi" if ip not in before else "Çıktı" if ip not in after else "Değişti"
            changes.append(Change(status, before.get(ip), after.get(ip)))
    return changes
