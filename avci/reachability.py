"""Bounded ICMP availability checks on a directly connected IPv4 network."""
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from ipaddress import IPv4Network
from pathlib import Path
import re
import subprocess
import sys

from . import local
from .coverage import Inventory
from .metrics import ScanMetrics, clock_ns
from .model import Device, scope

LAN = tuple(map(IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
REPLIED = "Ping · Yanıt var"
SILENT = "Ping · Yanıt yok"
FAILED = "Ping · Hata"
NOTES = {
    REPLIED: "ICMP yanıtı alındı.",
    SILENT: "Yanıt alınmadı. Cihaz kapalı veya ICMP engellenmiş olabilir.",
    FAILED: "Ping tamamlanamadı. Sistem izinlerini ve bağlantıyı kontrol edin.",
}


def plan(network):
    if network is None:
        raise ValueError("Ping için IP adresi veya CIDR girin.")
    if network.prefixlen < 24:
        raise ValueError("Tek seferde /24 veya daha küçük bir alt ağ seçin.")
    if not any(network.subnet_of(block) for block in LAN):
        raise ValueError("Adres bağlı yerel ağ kapsamı dışında.")
    matches = []
    for name, ip, mask in local.interfaces():
        link = scope(ip, mask)
        if link.prefixlen and network.subnet_of(link):
            matches.append((link.prefixlen, name, link))
    if not matches:
        raise ValueError("Ping yalnızca doğrudan bağlı yerel ağları destekler. VPN rotası tek başına yeterli değil.")
    _, interface, link = max(matches)
    excluded = {link.network_address, link.broadcast_address} if link.prefixlen < 31 else set()
    addresses = [ip for ip in network.hosts() if ip not in excluded]
    if not addresses:
        raise ValueError("Ağ veya yayın adresi yerine bir cihaz adresi girin.")
    return interface, addresses


def _sent_payload(output):
    """Only count an explicitly reported payload and a confirmed single send."""
    if not re.search(rb"^1 packets? transmitted,", output, re.M):
        return None
    header = re.match(rb"PING [^\r\n]+? (\d{1,5})(?:\(\d+\))? (?:data bytes|bytes of data)\.?\r?$",
                      output, re.M)
    return int(header[1]) if header else None


def _ping(binary, interface, ip):
    apple = sys.platform == "darwin"
    options = ["-b", interface, "-t", "1"] if apple else ["-I", interface, "-W", "1"]
    try:
        proc = subprocess.run([binary, "-n", "-c", "1", *options, str(ip)],
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=2)
    except subprocess.TimeoutExpired:
        return Device(ip, labels=FAILED), None
    status = {0: REPLIED, 2 if apple else 1: SILENT}.get(proc.returncode, FAILED)
    return Device(ip, labels=status), _sent_payload(proc.stdout) if status != FAILED else None


def check(network, progress):
    """Return a complete report, or None when the user cancels."""
    interface, addresses = plan(network)
    binary = next((p for p in ("/sbin/ping", "/usr/bin/ping", "/bin/ping") if Path(p).is_file()), None)
    if not binary:
        raise ValueError("Sistemde ping komutu bulunamadı.")
    started = clock_ns()
    results = []
    payloads = []
    remaining = iter(addresses)
    with ThreadPoolExecutor(max_workers=4) as pool:
        pending = set()
        while len(results) < len(addresses):
            if not progress(interface, len(addresses), results):
                return None
            while len(pending) < 4:
                address = next(remaining, None)
                if address is None:
                    break
                pending.add(pool.submit(_ping, binary, interface, address))
            done, pending = wait(pending, timeout=0.1, return_when=FIRST_COMPLETED)
            for job in done:
                device, payload = job.result()
                results.append(device)
                payloads.append(payload)
    sent = sum(payloads) if None not in payloads else None
    metrics = ScanMetrics.elapsed(started, ping_payload_sent_bytes=sent)
    return Inventory(sorted(results, key=lambda item: item.ip), metrics=metrics)


def is_report(rows):
    if getattr(rows, "scan_info", None) and not rows:
        return rows.scan_info.mode == "ping"
    return bool(rows) and all(d.labels in (REPLIED, SILENT, FAILED) and not d.ports for d in rows)


def counts(rows):
    return tuple(sum(d.labels == status for d in rows) for status in (REPLIED, SILENT, FAILED))


def summary(rows):
    ok, silent, errors = counts(rows)
    return f"{ok} yanıt   ·   {silent} yanıtsız   ·   {errors} hata"
