"""Review-only identity suggestions from two local inventory snapshots."""
from collections import defaultdict
from dataclasses import dataclass, replace
from ipaddress import IPv4Address
import unicodedata

from .identity import mac_key, match
from .integrity import Integrity

POSSIBLE = "Olası IP değişikliği"
LEVELS = ("Yüksek", "Orta", "Düşük", "Belirsiz", "Çelişkili")


@dataclass(frozen=True)
class Suggestion:
    sources: tuple
    level: str
    reasons: tuple

    @property
    def reviewable(self):
        return len(self.sources) == 1 and self.level in LEVELS[:3]

    def details(self):
        return [("Önceki IP adayı", ", ".join(map(str, self.sources))),
                ("Kimlik güveni", self.level), *[("Gerekçe", r) for r in self.reasons],
                ("Geçmiş", "Ayrı tutuluyor")]

    def record(self):
        return dict(sources=list(map(str, self.sources)), level=self.level, reasons=list(self.reasons))

    @classmethod
    def read(cls, data):
        if data is None:
            return None
        if not isinstance(data, dict) or data.get("level") not in LEVELS:
            raise ValueError("Geçersiz kimlik önerisi.")
        ips, reasons = data.get("sources"), data.get("reasons")
        if (not isinstance(ips, list) or not 1 <= len(ips) <= 10 or not all(isinstance(ip, str) for ip in ips)
                or not isinstance(reasons, list) or not 1 <= len(reasons) <= 12
                or not all(isinstance(r, str) and 0 < len(r) <= 256 and r.isprintable() for r in reasons)):
            raise ValueError("Geçersiz kimlik gerekçesi.")
        return cls(tuple(IPv4Address(ip) for ip in ips), data["level"], tuple(reasons))


def text(value):
    value = unicodedata.normalize("NFC", str(value or "")).casefold()
    value = " ".join(value.split()).rstrip(".")
    if not value.isprintable():
        return ""
    if value in {"-", "—", "unknown", "localhost", "localhost.localdomain", "n/a", "none", "bilinmiyor"}:
        return ""
    return value


def names(device):
    name = text(device.name)
    if not name or name.replace(".", "").isdigit():
        name = ""
    tls = text(device.tls)
    if "*" in tls or "." not in tls or " " in tls or tls.replace(".", "").isdigit():
        tls = ""
    return name, tls


def evidence(device):
    host = device.deep_host or {}
    systems = [item for item in host.get("os", []) if item.get("name")]
    system = max(systems, key=lambda item: item.get("accuracy") or 0, default={})
    versions = frozenset((p.get("port"), text(p["version"])) for p in host.get("ports", [])
                         if text(p.get("version")))
    return {"İşletim sistemi": text(system.get("name")), "Servis sürümleri": versions,
            "HTTP başlığı": text(device.title), "Teknoloji": text(device.tech),
            "Açık portlar": frozenset(device.ports)}


def propose(previous, current):
    """Index name anchors once. Never use port or OS similarity alone."""
    prior_info, info = Integrity.of(previous), Integrity.of(current)
    if prior_info.workspace != info.workspace:
        return {}
    if prior_info.target and info.target and prior_info.target != info.target:
        return {}
    before, after = ({d.ip: d for d in rows} for rows in (previous, current))
    pairs, ambiguous = match(before, after)
    used = set(pairs.values())
    excluded = {IPv4Address(h["ip"]) for rows in (previous, current)
                for h in getattr(rows, "unconfirmed", ())}
    indexes = []
    for records in (before, after):
        index = defaultdict(list)
        for ip, device in records.items():
            for kind, value in enumerate(names(device)):
                if value:
                    index[kind, value].append(ip)
        indexes.append(index)
    old_index, new_index = indexes
    hints = {}
    for ip, new in after.items():
        if (ip in pairs or ip in before or ip in excluded or new.previous_ip
                or mac_key(new.mac) in ambiguous or not prior_info.covers(ip)):
            continue
        keys = [(i, value) for i, value in enumerate(names(new)) if value and (i, value) in old_index]
        if not keys:
            continue
        # Shared names cannot establish a one-to-one mapping, even after filtering.
        shared = any(len(old_index[k]) > 1 or len(new_index[k]) > 1 for k in keys)
        candidates = {addr for k in keys for addr in old_index[k][:10]
                      if addr not in used and addr not in after and addr not in excluded
                      and info.covers(addr) and mac_key(before[addr].mac) not in ambiguous
                      and not (mac_key(new.mac) and mac_key(before[addr].mac))}
        if not candidates:
            continue
        origins = tuple(sorted(candidates)[:10])
        if shared or len(origins) > 1:
            hints[ip] = Suggestion(origins, "Belirsiz", ("Ad veya TLS bilgisi tek bir cihazı ayırt etmiyor.",))
            continue
        old = before[origins[0]]
        hostname = any(k[0] == 0 for k in keys)
        reasons = [("Hostname" if i == 0 else "TLS adı") + " eşleşiyor · " + value[:128]
                   for i, value in keys]
        a, b = evidence(old), evidence(new)
        support = [k for k in a if a[k] and a[k] == b[k]]
        reasons.extend(f"{k} eşleşiyor" for k in support)
        if not hostname and not support:
            continue
        old_name, old_tls = names(old)
        new_name, new_tls = names(new)
        conflicting_tls = old_tls and new_tls and old_tls != new_tls
        if conflicting_tls:
            reasons.append("TLS adları farklı")
        if (a["İşletim sistemi"] and b["İşletim sistemi"] and
                a["İşletim sistemi"] != b["İşletim sistemi"]):
            level = "Çelişkili"
            reasons.append("İşletim sistemi tahminleri farklı")
        elif not hostname and old_name and new_name:
            level = "Çelişkili"
            reasons.append("Hostname farklı")
        elif hostname and (len(support) >= 2 or (len(keys) > 1 and new_tls != new_name)) and not conflicting_tls:
            level = "Yüksek"
        elif support:
            level = "Orta"
        else:
            level = "Düşük"
            reasons.append("Ek doğrulayıcı bilgi yok")
        hints[ip] = Suggestion(origins, level, tuple(reasons))
    # Two distinct anchors can still point to the same former address.
    owners = defaultdict(list)
    for ip, hint in hints.items():
        for source in hint.sources:
            owners[source].append(ip)
    for ips in owners.values():
        if len(ips) > 1:
            for ip in ips:
                hints[ip] = replace(hints[ip], level="Belirsiz", reasons=("Önceki IP için birden fazla aday var.",))
    return hints
