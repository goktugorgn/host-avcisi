"""Local, report-time device history. No network operations."""
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from ipaddress import IPv4Address
import re

from .integrity import Integrity
from .identity import AMBIGUOUS, MOVED, mac_key, match

LEFT = "Muhtemelen ayrıldı"
BACK = "Geri döndü"


def timestamp(path):
    match = re.fullmatch(r"host-avcisi-betik-(\d{8}-\d{6})-[\w-]+\.csv", path.name)
    if match:
        try:
            return int(datetime.strptime(match[1], "%Y%m%d-%H%M%S").timestamp())
        except (ValueError, OverflowError, OSError):
            pass
    return None


def scope_key(rows):
    info = Integrity.of(rows)
    ports = getattr(rows, "port_scope", None)
    if (not info.history_enabled or not info.target or info.state == "unknown" or info.empty or not ports
            or (info.selection and not info.target.subnet_of(info.selection))):
        return None
    return (info.workspace, info.target, ports.numbers, getattr(rows, "deep_settings", None), info.low_traffic)


def date(value):
    return datetime.fromtimestamp(value, timezone.utc).astimezone().strftime("%d.%m.%Y %H:%M")


@dataclass(frozen=True)
class Entry:
    first: int
    last: int
    seen: int
    misses: int = 0
    returned: bool = False
    mac: str = ""
    ip_history: tuple = ()
    ambiguous: bool = False

    @property
    def previous_ip(self):
        if len(self.ip_history) > 1 and self.ip_history[-1][0] == self.last:
            return IPv4Address(self.ip_history[-2][1])
        return None

    def details(self):
        lines = [("İlk görülme", date(self.first)), ("Son görülme", date(self.last)),
                 ("Görülme sayısı", str(self.seen)), ("Ardışık kayıp", str(self.misses))]
        if self.returned and self.previous_ip:
            lines.append(("Yeniden görülme", BACK))
        if self.ip_history:
            lines.append(("IP değişikliği", str(len(self.ip_history) - 1)))
            lines.extend(("IP geçmişi", f"{date(at)} · {ip}") for at, ip in self.ip_history)
        return lines


@dataclass(frozen=True)
class Timeline:
    at: int
    entries: dict
    minimum: int
    hours: int
    complete: bool
    displaced: dict = field(default_factory=dict)

    def filtered(self, network):
        if network is None:
            return self

        def restrict(entry):
            addresses = tuple(pair for pair in entry.ip_history if IPv4Address(pair[1]) in network)
            return replace(entry, ip_history=addresses)
        return replace(self, entries={ip: restrict(e) for ip, e in self.entries.items() if ip in network},
                       displaced={mac: restrict(e) for mac, e in self.displaced.items()
                                  if IPv4Address(e.ip_history[-1][1]) in network})

    def join_confirmed(self, origin, destination):
        """Create a separate snapshot only after an explicit UI decision."""
        old, new = self.entries.get(origin), self.entries.get(destination)
        if (not old or not new or old.last >= new.first or new.last != self.at
                or old.ambiguous or new.ambiguous or (old.mac and new.mac)):
            raise ValueError("Ayrı ve çakışmayan iki geçmiş gerekli.")
        addresses = (old.ip_history or ((old.first, str(origin)),)) + (
            new.ip_history or ((new.first, str(destination)),))
        entries = dict(self.entries)
        del entries[origin]
        entries[destination] = replace(new, first=old.first, seen=old.seen + new.seen,
                                       mac=new.mac or old.mac, ip_history=addresses)
        return replace(self, entries=entries)

    def configured(self, options):
        return replace(self, minimum=int(options.history_misses), hours=int(options.history_hours))

    def status(self, entry):
        if entry.ambiguous:
            return AMBIGUOUS
        if entry.last == self.at and entry.previous_ip:
            return MOVED
        if entry.returned:
            return BACK
        if entry.misses and self.complete:
            if entry.misses >= self.minimum and self.at - entry.last >= self.hours * 3600:
                return LEFT
            return "Doğrulanamadı"
        return "Görüldü" if entry.last == self.at else "Değerlendirilmedi"

    def record(self):
        return dict(at=self.at, minimum=self.minimum, hours=self.hours, complete=self.complete,
                    displaced={mac: vars(e) for mac, e in self.displaced.items()},
                    entries={str(ip): dict(vars(e), status=self.status(e)) for ip, e in self.entries.items()})

    @classmethod
    def read(cls, data):
        if data is None:
            return None

        def number(obj, key, low, high):
            n = obj.get(key)
            if type(n) is not int or not low <= n <= high:
                raise ValueError("Geçersiz cihaz geçmişi.")
            return n

        if (not isinstance(data, dict) or not isinstance(data.get("entries"), dict)
                or type(data.get("complete")) is not bool):
            raise ValueError("Geçersiz cihaz geçmişi.")
        at = number(data, "at", 0, 32503680000)

        def read_entry(raw):
            if not isinstance(raw, dict) or not isinstance(raw.get("mac"), str) or type(raw.get("returned")) is not bool:
                raise ValueError("Geçersiz geçmiş kaydı.")
            if raw["mac"] and not re.fullmatch("[a-f0-9]{12}", raw["mac"]):
                raise ValueError("Geçersiz geçmiş MAC adresi.")
            first = number(raw, "first", 0, at)
            last = number(raw, "last", first, at)
            misses = number(raw, "misses", 0, 10**9)
            if raw["returned"] and (misses or last != at):
                raise ValueError("Tutarsız geri dönüş kaydı.")
            addresses = raw.get("ip_history", [])
            if not isinstance(addresses, (list, tuple)) or type(raw.get("ambiguous", False)) is not bool:
                raise ValueError("Geçersiz IP geçmişi.")
            history = []
            for pair in addresses:
                if (not isinstance(pair, (list, tuple)) or len(pair) != 2 or type(pair[0]) is not int
                        or not first <= pair[0] <= last or (history and pair[0] <= history[-1][0])
                        or not isinstance(pair[1], str)):
                    raise ValueError("Geçersiz IP geçmişi.")
                history.append((pair[0], str(IPv4Address(pair[1]))))
            return Entry(first, last, number(raw, "seen", 1, 10**9), misses, raw["returned"],
                         mac_key(raw["mac"]), tuple(history), raw.get("ambiguous", False))

        entries = {IPv4Address(ip): read_entry(raw) for ip, raw in data["entries"].items()}
        if any(e.ip_history and e.ip_history[-1][1] != str(ip) for ip, e in entries.items()):
            raise ValueError("IP geçmişi son adresle uyuşmuyor.")
        archive = data.get("displaced", {})
        if not isinstance(archive, dict):
            raise ValueError("Geçersiz geçmiş arşivi.")
        displaced = {key: read_entry(raw) for key, raw in archive.items()}
        if any(not e.ip_history or not e.mac or key != e.mac for key, e in displaced.items()):
            raise ValueError("Geçersiz geçmiş arşivi.")
        return cls(at, entries, number(data, "minimum", 1, 1000),
                   number(data, "hours", 0, 87600), data["complete"], displaced)

    @classmethod
    def advance(cls, previous, rows, at, options):
        info = Integrity.of(rows)
        complete = info.state == "completed"
        old = previous.entries if previous else {}
        displaced = dict(previous.displaced) if previous else {}
        live = {d.ip: d for d in rows if info.covers(d.ip)}
        pairs, ambiguous = match(old, live)
        used = set(pairs.values())
        entries = {}
        for ip, device in live.items():
            mac = mac_key(device.mac)
            origin = pairs.get(ip)
            prior = old.get(origin)
            if mac and prior and prior.mac and mac != prior.mac:
                prior = None
                used.discard(origin)
            if mac and mac not in ambiguous and mac in displaced and not (prior and prior.mac == mac):
                prior = displaced.pop(mac)
                origin = IPv4Address(prior.ip_history[-1][1])
            if prior:
                addresses = prior.ip_history or ((prior.first, str(origin)),)
                if origin != ip:
                    addresses += ((at, str(ip)),)
                entries[ip] = Entry(prior.first, at, prior.seen + 1, 0, prior.misses > 0,
                                    mac or prior.mac, addresses, (mac or prior.mac) in ambiguous)
            else:
                entries[ip] = Entry(at, at, 1, mac=mac, ip_history=((at, str(ip)),), ambiguous=mac in ambiguous)
        for ip, prior in old.items():
            if ip in used:
                continue
            uncertain = prior.mac in ambiguous
            missing = replace(prior, misses=prior.misses + int(complete and not uncertain),
                              returned=False, ambiguous=uncertain)
            if ip not in entries:
                entries[ip] = missing
            elif prior.mac and not uncertain:
                # DHCP reused the address before its former owner appeared elsewhere.
                displaced[prior.mac] = replace(missing, ip_history=prior.ip_history or ((prior.first, str(ip)),))
        return cls(at, entries, int(options.history_misses), int(options.history_hours), complete, displaced)


def previous_addresses(rows):
    timeline = getattr(rows, "timeline", None)
    moves = {}
    for device in rows:
        entry = timeline.entries.get(device.ip) if timeline else None
        if device.previous_ip:
            moves[device.ip] = device.previous_ip
        elif entry and timeline.status(entry) == MOVED:
            moves[device.ip] = entry.previous_ip
    return moves
