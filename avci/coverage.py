"""Report-time TCP scope, independent of today's presets and settings."""
from dataclasses import dataclass, field
import re

from .options import PORT_MODES, SPEED_PROFILES, choice_label


@dataclass(frozen=True)
class DeepSettings:
    speed_profile: str
    timeout_limits: bool

    def __post_init__(self):
        if self.speed_profile not in SPEED_PROFILES or type(self.timeout_limits) is not bool:
            raise ValueError("Geçersiz derin tarama ayarları.")

    @property
    def label(self):
        name = choice_label("speed_profile", self.speed_profile)
        return f"Hız profili · {name} · Süre sınırı {'açık' if self.timeout_limits else 'kapalı'}"


@dataclass(frozen=True)
class PortScope:
    mode: str
    ports: str
    numbers: frozenset = field(init=False, repr=False, compare=False)

    def __post_init__(self):
        if self.mode not in PORT_MODES or not isinstance(self.ports, str):
            raise ValueError("Geçersiz port profili.")
        intervals = []
        for token in self.ports.split(","):
            match = re.fullmatch(r"([0-9]{1,5})(?:-([0-9]{1,5}))?", token.strip())
            if not match:
                raise ValueError("Geçersiz TCP kapsamı.")
            low, high = int(match[1]), int(match[2] or match[1])
            if not 1 <= low <= high <= 65535:
                raise ValueError("Geçersiz TCP aralığı.")
            intervals.append((low, high))
        numbers = set()
        last = 0
        for low, high in sorted(intervals):
            numbers.update(range(max(low, last + 1), high + 1))
            last = max(last, high)
        object.__setattr__(self, "numbers", frozenset(numbers))

    @property
    def label(self):
        return f"{choice_label('port_mode', self.mode)} · {len(self.numbers)} TCP"

    @property
    def brief(self):
        name = {"default": "Varsayılan", "top100": "Yaygın", "well_known": "🧭 Geniş", "custom": "Özel"}
        return f"{name[self.mode]} ({len(self.numbers)})"

    def record(self):
        return {"mode": self.mode, "ports": self.ports}

    @classmethod
    def read(cls, data):
        if data is None:
            return None
        if not isinstance(data, dict):
            raise ValueError("Geçersiz TCP kapsamı.")
        return cls(data.get("mode"), data.get("ports"))


class Inventory(list):
    """Keep the report scope even for an empty list or a filtered export."""

    def __init__(self, devices=(), port_scope=None, metrics=None, route=None, *,
                 scan_info=None, health=None, unconfirmed=(), deep_settings=None, integrity=None, timeline=None):
        super().__init__(devices)
        self.port_scope = port_scope
        self.metrics = metrics
        self.route = route
        self.health = health
        self.scan_info = scan_info
        self.unconfirmed = tuple(unconfirmed)
        self.deep_settings = deep_settings
        self.integrity = integrity
        self.timeline = timeline
