"""Optional snapshot of the OS route for one IPv4 address. No network probes."""
from dataclasses import asdict, dataclass
from ipaddress import IPv4Address, IPv4Network
import json
import re
import subprocess
import sys

from . import local


KINDS = {
    "direct": "Doğrudan bağlı",
    "routed": "Yönlendirilmiş",
    "tunnel": "Olası VPN / tünel",
    "local": "Bu bilgisayar",
    "blocked": "Rota engelli",
    "missing": "Rota yok",
    "unknown": "Rota okunamadı",
}


def sample(network):
    return str(network.network_address + int(network.prefixlen < 31))


@dataclass(frozen=True)
class Route:
    target: str
    address: str
    kind: str
    interface: str = ""
    source: str = ""
    gateway: str = ""
    interface_ip: str = ""

    def __post_init__(self):
        if not all(isinstance(value, str) for value in asdict(self).values()):
            raise ValueError("Geçersiz rota bilgisi.")
        net = IPv4Network(self.target)
        if (str(net) != self.target or sample(net) != self.address or self.kind not in KINDS
                or not re.fullmatch(r"[a-zA-Z0-9_.:@-]{0,63}", self.interface)
                or (self.kind in ("direct", "routed", "tunnel", "local") and not self.interface)):
            raise ValueError("Geçersiz rota bilgisi.")
        for ip in (self.source, self.gateway, self.interface_ip):
            if ip:
                IPv4Address(ip)

    def record(self):
        return asdict(self)

    @classmethod
    def read(cls, value):
        if value is None:
            return None
        if not isinstance(value, dict):
            raise ValueError("Geçersiz rota kaydı.")
        try:
            return cls(**value)
        except TypeError:
            raise ValueError("Geçersiz rota kaydı.") from None

    @property
    def brief(self):
        return " · ".join(filter(None, (KINDS[self.kind], self.interface, self.source or self.interface_ip)))

    def details(self):
        rows = [("Hedef", self.target), ("Rota örneği", self.address)]
        if self.kind in ("unknown", "blocked", "missing"):
            rows.append(("Rota durumu", KINDS[self.kind]))
        else:
            rows.extend([("Rota durumu", "Sistemde mevcut"), ("Bağlantı", KINDS[self.kind])])
        for label, value in (("Arayüz", self.interface), ("Kaynak IP", self.source),
                             ("Arayüz IP", self.interface_ip), ("Ağ geçidi", self.gateway)):
            if value:
                rows.append((label, value))
        if self.kind in ("routed", "tunnel"):
            rows.append(("MAC / ARP", "Uzak cihazın MAC adresi bu rotada görünmeyebilir."))
        if self.kind == "tunnel":
            rows.append(("Tünel", "Arayüz adına göre tahmin. VPN bağlantısı doğrulanmadı."))
        rows.append(("Kapsam", "Sistem rotası yalnızca örnek IP için sorgulandı. Erişim ve gerçek çıkış doğrulanmadı."))
        return rows


def parse_route(network, output, mac):
    target, ip = str(network), sample(network)
    source = interface_ip = gateway = ""
    if mac:
        fields = dict(re.findall(r"^\s*([a-z]+):\s*(\S+)", output, re.M))
        flags = fields.get("flags", "").strip("<>").split(",")
        if {"REJECT", "BLACKHOLE"}.intersection(flags):
            return Route(target, ip, "blocked")
        dev = fields["interface"]
        via = "GATEWAY" in flags
        if via:
            gateway = fields.get("gateway", "")
            if gateway.startswith("link#"):
                gateway = ""
        # A macOS interface address alone does not prove source selection.
        try:
            addresses = {addr for name, addr, _ in local.interfaces() if name == dev}
            if len(addresses) == 1:
                interface_ip = addresses.pop()
        except ValueError:
            pass
        own = dev == "lo0" or "LOCAL" in flags
    else:
        entries = json.loads(output)
        if not isinstance(entries, list) or len(entries) != 1 or not isinstance(entries[0], dict):
            raise ValueError("Belirsiz rota.")
        entry = entries[0]
        if entry.get("type") in ("blackhole", "unreachable", "prohibit", "throw"):
            return Route(target, ip, "blocked")
        dev = entry["dev"]
        source = entry.get("prefsrc", "")
        gateway = entry.get("gateway", "")
        via = bool(gateway)
        own = entry.get("type") == "local" or dev == "lo"
    kind = "routed" if via else "direct"
    if own:
        kind = "local"
    elif re.match(r"^(?:utun|tun|wg|ppp|ipsec|tap|vpn|tailscale|wireguard)", dev, re.I):
        kind = "tunnel"
    return Route(target, ip, kind, dev, source, gateway, interface_ip)


def snapshot(network):
    """Look up the route locally without connecting or resolving any names."""
    ip = sample(network)
    mac = sys.platform == "darwin"
    try:
        command = (["/sbin/route", "-n", "get", "-inet", ip] if mac else
                   [local.ip_binary(), "-j", "-4", "route", "get", ip])
        result = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True,
                                timeout=2, text=True, errors="replace", env={"LC_ALL": "C"})
        if not result.returncode:
            return parse_route(network, result.stdout, mac)
        if re.search("network is unreachable|not in table|no route to host", result.stderr, re.I):
            return Route(str(network), ip, "missing")
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
        pass
    return Route(str(network), ip, "unknown")


def health_warning(network, first):
    """Compare local interface prefixes with OS route decisions, without probes."""
    if first is None or first.kind == "unknown":
        return ()
    try:
        addresses = local.interfaces()
    except ValueError:
        return ()
    own = {IPv4Address(ip) for _, ip, _ in addresses}
    prefixes = [(name, IPv4Network(f"{ip}/{prefix}", strict=False))
                for name, ip, prefix in addresses]
    matches = [(name, net) for name, net in prefixes if network.subnet_of(net)]
    if not matches:
        return ()  # A remote destination normally needs a gateway.
    longest = max(net.prefixlen for _, net in matches)
    expected = {name for name, net in matches if net.prefixlen == longest}
    local_net = next(net for _, net in matches if net.prefixlen == longest)
    # The first usable address can be the router itself, with a separate /32.
    sample_ip = IPv4Address(first.address)
    checks = [sample_ip]
    midpoint = network.network_address + network.num_addresses // 2
    for offset in range(min(len(own) + 2, network.num_addresses // 2)):
        candidate = midpoint + offset
        if network.prefixlen < 31 and candidate == network.broadcast_address:
            break
        if candidate not in own and candidate != sample_ip:
            checks.append(candidate)
            break
    for ip in checks:
        if ip in own:
            continue
        route = first if ip == sample_ip else snapshot(IPv4Network(f"{ip}/32"))
        if route.kind == "unknown":
            continue
        if route.kind == "direct" and route.interface in expected:
            continue
        return (f"Yerel ağ   {local_net} · {', '.join(sorted(expected))}",
                f"Örnek IP   {ip} · {KINDS[route.kind]}",
                f"Arayüz     {route.interface or '—'} · Ağ geçidi {route.gateway or '—'}",
                "MAC bilgileri eksik kalabilir. VPN veya özel rota olabilir.",
                "Ağ ayarları değiştirilmeyecek.")
    return ()
