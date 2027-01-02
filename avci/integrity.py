"""Report provenance. A finished run does not prove every address responded."""
from dataclasses import dataclass, replace
from ipaddress import IPv4Network
from typing import Optional

from .options import workspace_name

STATES = {"completed": "Tamamlandı", "partial": "Kısmi", "unknown": "Bilinmiyor"}


@dataclass(frozen=True)
class Integrity:
    target: Optional[IPv4Network] = None
    state: str = "unknown"
    selection: Optional[IPv4Network] = None
    empty: bool = False
    low_traffic: bool = False
    history_enabled: bool = True
    workspace: str = "Varsayılan"

    @classmethod
    def finished(cls, target, partial=False):
        try:
            network = IPv4Network(str(target), strict=False)
        except ValueError:
            network = None
        return cls(network, "partial" if partial else "completed")

    @classmethod
    def read(cls, data):
        if data is None:
            return cls()
        if not isinstance(data, dict) or data.get("state") not in tuple(STATES):
            raise ValueError("Geçersiz tarama bütünlüğü.")
        target, selection = data.get("target"), data.get("filter")
        if any(v is not None and not isinstance(v, str) for v in (target, selection)):
            raise ValueError("Geçersiz tarama kapsamı.")
        if type(data.get("low_traffic", False)) is not bool or type(data.get("history_enabled", True)) is not bool:
            raise ValueError("Geçersiz tarama modu.")
        return cls(IPv4Network(target) if target is not None else None, data["state"],
                   IPv4Network(selection) if selection not in (None, "empty") else None,
                   selection == "empty", data.get("low_traffic", False), data.get("history_enabled", True),
                   workspace_name(data.get("workspace", "Varsayılan")))

    def filtered(self, network):
        if network is None or self.empty:
            return self
        if self.selection:
            if not self.selection.overlaps(network):
                return replace(self, selection=None, empty=True)
            if self.selection.subnet_of(network):
                return self
        return replace(self, selection=network)

    def covers(self, ip):
        return not self.empty and all(ip in net for net in (self.target, self.selection) if net)

    @classmethod
    def of(cls, rows):
        info = getattr(rows, "integrity", None) or cls()
        health = getattr(rows, "health", None)
        if getattr(rows, "unconfirmed", ()) or (health and health.inconsistent):
            return replace(info, state="partial")
        return info

    def record(self, rows):
        hosts = getattr(rows, "unconfirmed", ())
        timeouts = sum(bool(host.get("timed_out")) for host in hosts)
        return dict(state=self.state, workspace=self.workspace, low_traffic=self.low_traffic, history_enabled=self.history_enabled,
                    target=str(self.target) if self.target else None,
                    filter="empty" if self.empty else str(self.selection) if self.selection else None,
                    confirmed=len(rows), timed_out=timeouts, unconfirmed=len(hosts) - timeouts)

    def details(self, rows):
        data = self.record(rows)
        lines = [("Çalışma ortamı", self.workspace), ("Tarama bütünlüğü", STATES[self.state]), ("Başlangıç kapsamı", data["target"] or "Bilinmiyor")]
        if data["filter"]:
            lines.append(("Rapor filtresi", "Boş kesişim" if self.empty else data["filter"]))
        return lines + [("Doğrulanan cihaz", str(data["confirmed"])), ("Zaman aşımı", str(data["timed_out"])),
                        ("Diğer doğrulanamayan", str(data["unconfirmed"]))]
