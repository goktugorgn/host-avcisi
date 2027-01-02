"""Pure IPv4 scope, inventory and comparison logic."""
from dataclasses import dataclass, field, replace
from ipaddress import IPv4Address, IPv4Network
from typing import Optional, Tuple, TYPE_CHECKING
import re
import unicodedata

from .coverage import Inventory
from .approvals import RECALLED, REVIEW
from .identity import AMBIGUOUS, MOVED, REPLACED, mac_key, match
from .integrity import Integrity
from .suggestions import POSSIBLE, Suggestion, propose
from .timeline import BACK, LEFT, Entry

if TYPE_CHECKING:
    from .web import WebService


def clean(value):
    """Keep terminal controls, line breaks and bidi overrides out of display data."""
    text = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", str(value or ""))
    return " ".join("".join(
        " " if unicodedata.category(c).startswith("C") else c for c in text
    ).split())


def os_matches(host):
    """Order named matches first, then by confidence. Keep ties stable."""
    entries = host.get("os") if isinstance(host, dict) else None
    if not isinstance(entries, list):
        return []
    return sorted((item for item in entries if isinstance(item, dict)),
                  key=lambda item: (bool(clean(item.get("name"))),
                                    item["accuracy"] if type(item.get("accuracy")) is int else -1),
                  reverse=True)


def os_guess(device):
    """Return the primary Nmap OS guess with its confidence, if reported."""
    matches = os_matches(getattr(device, "deep_host", None))
    if not matches:
        return ""
    best = matches[0]
    name = clean(best.get("name") or "")
    if not name:
        return ""
    accuracy = best.get("accuracy")
    return f"{name} · %{accuracy} güven" if isinstance(accuracy, int) else name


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
    # Compare service versions separately so raw script output doesn't affect equality.
    deep_host: Optional[dict] = field(default=None, compare=False, repr=False)
    web_services: Tuple["WebService", ...] = field(default=(), compare=False, repr=False)
    identity_id: str = field(default="", compare=False)
    identity_source: str = field(default="", compare=False)
    identity_reason: str = field(default="", compare=False)
    previous_ip: Optional[IPv4Address] = field(default=None, compare=False)
    suggestion: Optional[Suggestion] = field(default=None, compare=False)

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
    version_changes: Tuple[Tuple[str, str, str], ...] = ()
    port_notes: Tuple[Tuple[str, str], ...] = ()
    os_changes: Tuple[Tuple[str, str], ...] = ()
    http_changes: Tuple[Tuple[int, str, str, str], ...] = ()
    unavailable: str = ""
    missing_record: bool = False
    history: Optional[Entry] = None
    address_only: bool = False

    @property
    def ip(self):
        return (self.new or self.old).ip


def select(devices, network):
    rows = sorted((d for d in devices if network is None or d.ip in network), key=lambda d: d.ip)
    unconfirmed = (h for h in getattr(devices, "unconfirmed", ()) if network is None or IPv4Address(h["ip"]) in network)
    if network is not None:
        rows = [replace(d, previous_ip=None) if d.previous_ip and d.previous_ip not in network else d for d in rows]
        rows = [replace(d, suggestion=None) if d.suggestion and
                any(ip not in network for ip in d.suggestion.sources) else d for d in rows]
    timeline = getattr(devices, "timeline", None)
    return Inventory(rows, getattr(devices, "port_scope", None), getattr(devices, "metrics", None),
                     getattr(devices, "route", None), unconfirmed=unconfirmed, health=getattr(devices, "health", None),
                     scan_info=getattr(devices, "scan_info", None),
                     deep_settings=getattr(devices, "deep_settings", None),
                     integrity=Integrity.of(devices).filtered(network),
                     timeline=timeline.filtered(network) if timeline else None)


def _port_notes(old, new, previous, current):
    """Only compare an observation with a report that included that port."""
    notes = []
    comparable = False
    for side, missing, report in (
        ("Şimdi", set(old.ports) - set(new.ports), current),
        ("Önce", set(new.ports) - set(old.ports), previous),
    ):
        if not missing:
            continue
        profile = getattr(report, "port_scope", None)
        if profile is None:
            groups = [("kapsam bilinmiyor", missing)]
        else:
            common = missing & profile.numbers
            comparable |= bool(common)
            groups = [("kapsam dışı", missing - common), ("açık görülmedi", common)]
        for reason, ports in groups:
            if ports:
                notes.append((f"{side} {reason}", ",".join(map(str, sorted(ports)))))
    return tuple(notes), comparable


def _version_changes(old, new):
    if not old or not new or not old.deep_host or not new.deep_host:
        return ()

    def versions(device):
        return {(p["port"], clean(p.get("protocol")).lower() or "tcp"): clean(p.get("version"))
                for p in device.deep_host["ports"]}

    before, after = versions(old), versions(new)
    changes = []
    for key in sorted(before.keys() & after.keys()):
        if before[key] != after[key]:
            port, protocol = key
            changes.append((f"{port}/{protocol}", before[key], after[key]))
    return tuple(changes)


def _os_changes(old, new):
    before = os_guess(old) if old else ""
    after = os_guess(new) if new else ""
    if not before or not after or before == after:
        return ()
    return ((before, after),)


def _http_changes(old, new):
    """Compare only observed status codes for the same port and URL."""
    if not old or not new:
        return ()

    def codes(device):
        result = {}
        for service in device.web_services:
            if service.url and service.status_code is not None:
                result.setdefault((service.port, service.url), set()).add(service.status_code)
        return {key: ", ".join(map(str, sorted(values))) for key, values in result.items()}

    before, after = codes(old), codes(new)
    return tuple((port, url, before[port, url], after[port, url])
                 for port, url in sorted(before.keys() & after.keys())
                 if before[port, url] != after[port, url])


def compare(previous, current, *, suggestions=None, confirmed=None):
    if Integrity.of(previous).workspace != Integrity.of(current).workspace:
        raise ValueError("Farklı çalışma ortamları karşılaştırılamaz.")
    before = {d.ip: d for d in previous}
    after = {d.ip: d for d in current}
    def missing(report):
        return {IPv4Address(h["ip"]): "Zaman aşımı" if h.get("timed_out") else "Doğrulanamadı"
                for h in getattr(report, "unconfirmed", ())}

    prior_info, now_info = Integrity.of(previous), Integrity.of(current)
    prior_missing, now_missing = missing(previous), missing(current)
    changes = []
    pairs, ambiguous = match(before, after)
    decisions = {}
    for d in current:
        old = before.get(d.previous_ip)
        if (d.identity_source == RECALLED and d.identity_id and old and old.ip not in after
                and (old.identity_id == d.identity_id or
                     (not old.identity_id and old.name and old.name.casefold() == d.name.casefold()))):
            decisions[d.ip] = old.ip
    decisions.update(confirmed or {})
    for ip, source in decisions.items():
        if ip in after and source in before and ip not in pairs and source not in pairs.values():
            pairs[ip] = source
    unmatched = before.keys() - set(pairs.values()) - after.keys()
    for ip in sorted(unmatched | after.keys()):
        new = after.get(ip)
        old = before[ip] if new is None else before.get(pairs.get(ip))
        old_mac = mac_key(old.mac) if old else ""
        new_mac = mac_key(new.mac) if new else ""
        if old_mac in ambiguous or new_mac in ambiguous:
            if old != new:
                changes.append(Change(AMBIGUOUS, old, new))
            continue
        if old and new and old_mac and new_mac and old_mac != new_mac:
            changes.append(Change(REPLACED, old, new))
            continue
        if old and new and old_mac and old_mac == new_mac and old.mac != new.mac:
            old = replace(old, mac=new.mac)
        if old is None and ip in prior_missing:
            changes.append(Change(prior_missing[ip], old, new, unavailable="Önceki rapor"))
            continue
        if old is None and not prior_info.covers(ip):
            changes.append(Change("Kapsam dışı", old, new, unavailable="Önceki rapor"))
            continue
        if new is None:
            reason = now_missing.get(ip)
            if reason is None:
                reason = "Doğrulanamadı" if now_info.covers(ip) else "Kapsam dışı"
            changes.append(Change(reason, old, new, unavailable="Güncel rapor",
                                  missing_record=reason == "Doğrulanamadı" and ip not in now_missing))
            continue
        versions = _version_changes(old, new)
        os_changes = _os_changes(old, new)
        http_changes = _http_changes(old, new)
        detail_changed = versions or os_changes or http_changes
        if old != new or detail_changed:
            status = "Eklendi" if old is None else "Değişti"
            notes = ()
            if old and new and old.ports != new.ports:
                notes, comparable = _port_notes(old, new, previous, current)
                if not comparable and not detail_changed and replace(old, ports=new.ports) == new:
                    status = "Kapsam"
            if old and new and old.ip != new.ip:
                status = MOVED
            changes.append(Change(status, old, new, versions, notes, os_changes, http_changes))
    result = history_changes(current, changes, previous)
    hints = propose(previous, current) if suggestions is None else suggestions
    return [replace(c, status=POSSIBLE, new=replace(c.new, suggestion=hints[c.ip]))
            if c.status == "Eklendi" and c.ip in hints else c for c in result]


def history_changes(current, changes=(), previous=None):
    """Annotate a comparison without adding absent IPs to the live inventory."""
    timeline = getattr(current, "timeline", None)
    prior_timeline = getattr(previous, "timeline", None)
    indexed = {c.ip: c for c in changes}
    for device in current:
        if device.identity_source == REVIEW:
            indexed[device.ip] = Change(REVIEW, None, device)
    if previous is None:
        for device in current:
            if device.identity_source == REVIEW:
                continue
            if device.suggestion and not device.previous_ip:
                indexed[device.ip] = Change(POSSIBLE, None, device)
            if device.previous_ip:
                indexed[device.ip] = Change(MOVED, Device(device.previous_ip, mac=device.mac), device, address_only=True)
    if not timeline or (prior_timeline and prior_timeline.at >= timeline.at):
        return [indexed[ip] for ip in sorted(indexed)]
    live = {d.ip: d for d in current}
    prior = {d.ip: d for d in previous or ()}
    before_scope = Integrity.of(previous)
    for ip, entry in timeline.entries.items():
        status = timeline.status(entry)
        item = indexed.get(ip)
        if item:
            indexed[ip] = replace(item, history=entry)
        if item and item.status in (MOVED, REPLACED, AMBIGUOUS, REVIEW):
            continue
        if status in (MOVED, AMBIGUOUS):
            if ip in live and (previous is None or (item and item.status == "Eklendi")):
                old = Device(entry.previous_ip, mac=live[ip].mac) if status == MOVED else None
                indexed[ip] = Change(status, old, live[ip], history=entry, address_only=True)
            continue
        if status not in (LEFT, BACK) or not before_scope.covers(ip):
            continue
        if item and item.unavailable and not item.missing_record:
            continue
        if status == LEFT:
            if ip in live or Integrity.of(current).state != "completed":
                continue
            item = item or Change(LEFT, prior.get(ip, Device(ip)), None, unavailable="Güncel rapor")
        else:
            if ip not in live:
                continue
            item = item or Change(BACK, prior.get(ip), live[ip])
        indexed[ip] = replace(item, status=status, history=entry)
    return [indexed[ip] for ip in sorted(indexed)]
