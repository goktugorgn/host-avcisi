"""Local, report-time device history. No network operations."""
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from ipaddress import IPv4Address
import re

from .integrity import Integrity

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
    return (info.target, ports.numbers, getattr(rows, "deep_settings", None), info.low_traffic)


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

    def details(self):
        return [("İlk görülme", date(self.first)), ("Son görülme", date(self.last)),
                ("Görülme sayısı", str(self.seen)), ("Ardışık kayıp", str(self.misses))]


@dataclass(frozen=True)
class Timeline:
    at: int
    entries: dict
    minimum: int
    hours: int
    complete: bool

    def filtered(self, network):
        if network is None:
            return self
        return replace(self, entries={ip: e for ip, e in self.entries.items() if ip in network})

    def configured(self, options):
        return replace(self, minimum=int(options.history_misses), hours=int(options.history_hours))

    def status(self, entry):
        if entry.returned:
            return BACK
        if entry.misses and self.complete:
            if entry.misses >= self.minimum and self.at - entry.last >= self.hours * 3600:
                return LEFT
            return "Doğrulanamadı"
        return "Görüldü" if entry.last == self.at else "Değerlendirilmedi"

    def record(self):
        return dict(at=self.at, minimum=self.minimum, hours=self.hours, complete=self.complete,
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
        entries = {}
        for ip, raw in data["entries"].items():
            if not isinstance(raw, dict) or not isinstance(raw.get("mac"), str) or type(raw.get("returned")) is not bool:
                raise ValueError("Geçersiz geçmiş kaydı.")
            if raw["mac"] and not re.fullmatch("[a-f0-9]{12}", raw["mac"]):
                raise ValueError("Geçersiz geçmiş MAC adresi.")
            first = number(raw, "first", 0, at)
            last = number(raw, "last", first, at)
            misses = number(raw, "misses", 0, 10**9)
            if raw["returned"] and (misses or last != at):
                raise ValueError("Tutarsız geri dönüş kaydı.")
            entries[IPv4Address(ip)] = Entry(first, last, number(raw, "seen", 1, 10**9),
                                             misses, raw["returned"], raw["mac"])
        return cls(at, entries, number(data, "minimum", 1, 1000),
                   number(data, "hours", 0, 87600), data["complete"])

    @classmethod
    def advance(cls, previous, rows, at, options):
        complete = Integrity.of(rows).state == "completed"
        old = previous.entries if previous else {}
        entries = {}
        info = Integrity.of(rows)
        for device in rows:
            if not info.covers(device.ip):
                continue
            mac = re.sub("[:-]", "", device.mac).lower()
            if not re.fullmatch("[0-9a-f]{12}", mac):
                mac = ""
            prior = old.get(device.ip)
            if prior and not (mac and prior.mac and mac != prior.mac):
                entries[device.ip] = Entry(prior.first, at, prior.seen + 1, 0, prior.misses > 0, mac or prior.mac)
            else:
                entries[device.ip] = Entry(at, at, 1, mac=mac)
        for ip, prior in old.items():
            if ip not in entries:
                entries[ip] = replace(prior, misses=prior.misses + int(complete), returned=False)
        return cls(at, entries, int(options.history_misses), int(options.history_hours), complete)
