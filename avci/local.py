"""Read the local machine's configured IPv4 network interface addresses."""
import json
from pathlib import Path
import re
import subprocess
import sys
from ipaddress import IPv4Address

from .model import clean, scope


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


def interfaces():
    if sys.platform == "darwin":
        command, parse = ["/sbin/ifconfig", "-a"], mac_addresses
    else:
        binary = next((d + "/ip" for d in ("/usr/sbin", "/sbin", "/usr/bin", "/bin")
                       if Path(d + "/ip").is_file()), None)
        if not binary:
            raise ValueError("Ağ arayüzü adresleri için iproute2 gerekli. IP elle girilebilir.")
        command, parse = [binary, "-j", "-4", "addr", "show"], linux_addresses
    try:
        output = subprocess.check_output(command, timeout=3, stderr=subprocess.DEVNULL, text=True)
        return [(clean(name), ip, str(scope(ip, mask).prefixlen))
                for name, ip, mask in parse(output) if not IPv4Address(ip).is_loopback]
    except (OSError, subprocess.SubprocessError, KeyError, ValueError, TypeError) as exc:
        raise ValueError("Ağ arayüzü adresleri okunamadı. IP elle girilebilir.") from exc


def suggest_prefix(address):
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
        for _, local_ip, prefix in interfaces():
            network = scope(local_ip, prefix)
            if target in network:
                return prefix, f"yerel arayüz /{prefix}"
    except ValueError:
        pass
    if target.is_private:
        return "24", "özel adres için /24 varsayımı"
    return "32", "tek adres için /32 varsayımı"
