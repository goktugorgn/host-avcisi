"""Read the local machine's configured IPv4 network interface addresses."""
import json
from pathlib import Path
import re
import subprocess
import sys
from ipaddress import IPv4Address, IPv4Network

from .model import clean, scope

PRIVATE_NETWORKS = tuple(map(IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def private_network_input(value):
    """Only suggest a mask while typing a complete private address ending in .0."""
    if not value.endswith(".0"):
        return False
    try:
        ip = IPv4Address(value)
    except ValueError:
        return False
    return any(ip in network for network in PRIVATE_NETWORKS)


def mac_addresses(output):
    interface = ""
    for line in output.splitlines():
        if line and not line[0].isspace():
            interface = line.split(":", 1)[0]
        match = re.match(r"\s+inet (\S+).*?\bnetmask (\S+)", line)
        if match:
            ip, mask = match.groups()
            if mask.startswith("0x"):
                mask = str(IPv4Address(int(mask, 16)))
            yield interface, ip, mask


def linux_addresses(output):
    for link in json.loads(output):
        for addr in link.get("addr_info", []):
            if addr.get("family") == "inet":
                yield link["ifname"], addr["local"], str(addr["prefixlen"])


def ip_binary():
    binary = next((d + "/ip" for d in ("/usr/sbin", "/sbin", "/usr/bin", "/bin")
                   if Path(d + "/ip").is_file()), None)
    if not binary:
        raise ValueError("Ağ arayüzü adresleri için iproute2 gerekli. IP elle girilebilir.")
    return binary


def interfaces():
    if sys.platform == "darwin":
        command, parse = ["/sbin/ifconfig", "-a"], mac_addresses
    else:
        command, parse = [ip_binary(), "-j", "-4", "addr", "show"], linux_addresses
    try:
        output = subprocess.check_output(command, timeout=3, stderr=subprocess.DEVNULL, text=True)
        return [(clean(name), ip, str(scope(ip, mask).prefixlen))
                for name, ip, mask in parse(output) if not IPv4Address(ip).is_loopback]
    except (OSError, subprocess.SubprocessError, KeyError, ValueError, TypeError) as exc:
        raise ValueError("Ağ arayüzü adresleri okunamadı. IP elle girilebilir.") from exc


def suggest_prefix(address, interface=None):
    """Infer a mask from a configured local route when possible.

    A bare IP has no mathematically recoverable subnet mask. We use the
    matching local interface when available, then a conservative /24 for
    private addresses and /32 for public addresses.
    """
    try:
        target = IPv4Address(address)
    except ValueError:
        return None, ""
    try:
        networks = (scope(ip, prefix) for name, ip, prefix in interfaces()
                    if interface is None or name == interface)
        best = max((net.prefixlen for net in networks if target in net), default=None)
        if best is not None:
            return str(best), f"yerel arayüz /{best}"
    except ValueError:
        pass
    if interface is not None:
        return None, ""
    if target.is_private:
        return "24", "özel adres için /24 varsayımı"
    return "32", "tek adres için /32 varsayımı"
