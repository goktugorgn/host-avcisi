"""Immutable observations from the run, never reconstructed from current preferences."""
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import json
import os
import re
import shutil
from pathlib import Path
from uuid import uuid4

from . import __version__, reachability
from .model import clean
from .options import FIELD_SPECS, choice_label

UNKNOWN = "Bilinmiyor"
MODES = {"normal": "Normal", "low_traffic": "Düşük trafik", "deep": "Derin", "ping": "Ping"}
TOOLS = ("naabu", "rustscan", "nmap", "httpx", "ping")
EXTRA = {"progress": "İşlem durumu", "notifications": "Kayıt bildirimi"}
LABELS = {**{k: spec[0] for k, spec in FIELD_SPECS.items()}, **EXTRA}


def _settings(values):
    if not isinstance(values, dict):
        raise ValueError("Geçersiz tarama ayarları.")
    result = {}
    for key, value in values.items():
        if key not in LABELS:
            continue
        toggle = key in EXTRA or FIELD_SPECS[key][1] == "toggle"
        if not isinstance(value, bool if toggle else str):
            raise ValueError("Geçersiz tarama ayarı.")
        result[key] = value if toggle else clean(value)
    return result


@dataclass(frozen=True)
class ScanInfo:
    run_id: str
    started: str
    version: str
    target: str
    mode: str
    privilege: str
    attempts: tuple
    stages: tuple
    settings: dict
    effective: dict = field(default_factory=dict)
    versions: dict = field(default_factory=dict)

    @property
    def actual(self):
        return self.attempts[-1] if self.attempts else UNKNOWN

    @property
    def selected(self):
        return "ping" if self.mode == "ping" else self.settings.get("engine", UNKNOWN)

    @property
    def fallback(self):
        return len(self.attempts) > 1 or self.selected not in ("auto", UNKNOWN, self.actual)

    def record(self):
        return dict(asdict(self), selected_engine=self.selected, actual_engine=self.actual,
                    fallback=self.fallback)

    @classmethod
    def read(cls, data):
        if data is None:
            return None
        try:
            if not isinstance(data, dict) or data.get("mode") not in tuple(MODES):
                raise ValueError
            values = [data[key] for key in ("run_id", "started", "version", "target", "mode", "privilege")]
            if not all(isinstance(v, str) and clean(v) == v and v for v in values):
                raise ValueError
            for key in ("attempts", "stages"):
                if not isinstance(data[key], (tuple, list)) or any(v not in TOOLS for v in data[key]):
                    raise ValueError
            if not data["attempts"] or data["privilege"] not in ("root", "user", "sudo"):
                raise ValueError
            versions = data.get("versions", {})
            if not isinstance(versions, dict) or any(k not in TOOLS or not isinstance(v, str)
                                                     for k, v in versions.items()):
                raise ValueError
            return cls(*values, tuple(data["attempts"]), tuple(data["stages"]),
                       _settings(data["settings"]), _settings(data.get("effective", {})),
                       {k: clean(v) for k, v in versions.items()})
        except (TypeError, KeyError, ValueError):
            raise ValueError("Geçersiz tarama kimliği.") from None


def ping_info(network, options, progress, notifications):
    return ScanInfo(str(uuid4()), datetime.now(timezone.utc).isoformat(timespec="seconds"), __version__,
                    str(network), "ping", "root" if os.geteuid() == 0 else "user", ("ping",), ("ping",),
                    _settings(dict(asdict(options), progress=progress, notifications=notifications)))


def _brew_version(tool):
    """Use the local installation receipt without invoking tools or update checks."""
    try:
        binary = shutil.which(tool)
        if binary:
            keg = Path(binary).resolve().parent.parent
            if (keg.parent.parent.name == "Cellar" and (keg / "INSTALL_RECEIPT.json").is_file()
                    and re.fullmatch(r"[0-9][a-zA-Z0-9._+-]*", keg.name)):
                return keg.name
    except (OSError, RuntimeError):
        pass
    return None


def read_run(target):
    """The script writes only allowlisted key/value pairs in its private run directory."""
    path = os.environ.get("HOST_AVCISI_RUN_FILE")
    if not path:
        return None
    fields = Path(path).read_bytes().decode("utf-8", "replace").split("\0")
    if fields.pop() or len(fields) % 2:
        raise ValueError("Eksik tarama kimliği.")
    pairs = list(zip(fields[::2], fields[1::2]))
    data = dict(pairs)
    if ("effective", "1") not in pairs or not all(data.get(k) for k in ("started", "mode", "privilege")):
        raise ValueError("Eksik tarama kimliği.")
    selected, effective = {}, {}
    for key, value in pairs:
        if key == "effective":
            break
        if key in LABELS:
            selected[key] = value == "1" if key in EXTRA or FIELD_SPECS[key][1] == "toggle" else value
    if data.get("ui"):
        selected = _settings(json.loads(data["ui"]))
    for key, value in pairs[pairs.index(("effective", "1")) + 1:]:
        if key in FIELD_SPECS:
            effective[key] = value == "1" if FIELD_SPECS[key][1] == "toggle" else value
    attempts = tuple(v for k, v in pairs if k == "attempt")
    stages = tuple(dict.fromkeys(v for k, v in pairs if k in ("stage", "attempt")))
    effective["intel"] = "httpx" in stages
    versions = {}
    for tool in stages:
        if tool in TOOLS:
            name = "httpx-toolkit" if tool == "httpx" and data.get("httpx_bin") == "httpx-toolkit" else tool
            version = _brew_version(name)
            if version:
                versions[tool] = version
    version_file = Path(path).with_suffix(".version")
    if version_file.is_file():
        version = clean(version_file.read_text(errors="replace"))
        if version:
            versions["nmap"] = version
    return ScanInfo.read(dict(run_id=str(uuid4()), started=data["started"], version=__version__,
                              target=target, mode=data["mode"], privilege=data["privilege"],
                              attempts=attempts, stages=stages, settings=selected,
                              effective=effective, versions=versions))


def mode_of(rows):
    info = getattr(rows, "scan_info", None)
    if info:
        return MODES[info.mode]
    if reachability.is_report(rows):
        return MODES["ping"]
    if getattr(rows, "deep_settings", None) or any(d.deep_host for d in rows):
        return MODES["deep"]
    integrity = getattr(rows, "integrity", None)
    if integrity and integrity.low_traffic:
        return MODES["low_traffic"]
    return UNKNOWN


def compact(rows):
    info = getattr(rows, "scan_info", None)
    return f"{mode_of(rows)} / {info.actual if info else UNKNOWN}"


def brief(rows):
    info = getattr(rows, "scan_info", None)
    if not info:
        return f"{mode_of(rows)} · Motor {UNKNOWN}"
    return f"{mode_of(rows)} · Seçilen {info.selected} · Çalışan {info.actual}"


def setting(key, value):
    if value is None:
        return UNKNOWN
    if isinstance(value, bool):
        return "Açık" if value else "Kapalı"
    if not value:
        return {"ports": "Özel liste yok", "httpx_rate_limit": "Sınırsız"}.get(key, "Otomatik")
    return choice_label(key, value)


def conditions(rows):
    info = getattr(rows, "scan_info", None)
    settings = dict(info.settings) if info else {}
    profile = getattr(rows, "port_scope", None)
    if profile:
        settings.setdefault("port_mode", profile.mode)
        if profile.mode == "custom":
            settings.setdefault("ports", profile.ports)
    deep = getattr(rows, "deep_settings", None)
    if deep:
        settings.setdefault("speed_profile", deep.speed_profile)
        settings.setdefault("timeout_limits", deep.timeout_limits)
    data = {"Mod": mode_of(rows), "Seçilen motor": info.selected if info else UNKNOWN,
            "Çalışan motor": info.actual if info else UNKNOWN,
            "Motor geçişi": (" → ".join(info.attempts) if info.fallback else "Yok") if info else UNKNOWN,
            "Araçlar": " · ".join(info.stages) if info else UNKNOWN,
            "Yetki": {"root": "Yönetici", "sudo": "Nmap için sudo", "user": "Kullanıcı"}.get(
                info.privilege if info else "", UNKNOWN),
            "Host Avcısı": info.version if info else UNKNOWN}
    for tool in TOOLS:
        if info and tool in info.stages:
            data[f"{tool} sürümü"] = info.versions.get(tool, UNKNOWN)
    for key, label in LABELS.items():
        if key != "engine":
            data[label] = setting(key, settings.get(key))
    if info:
        for key, value in info.effective.items():
            data["Uygulanan · " + LABELS[key]] = setting(key, value)
    return data


def details(rows):
    info = getattr(rows, "scan_info", None)
    fields = conditions(rows)
    fields = list(fields.items())
    first_setting = next(i for i, (name, _) in enumerate(fields) if name == LABELS["route_mode"])
    fields.insert(first_setting, ("Ayarlar", "Tarama anındaki seçimler. Diğer modların ayarları da dahildir."))
    return [("Tarama kimliği", info.run_id if info else UNKNOWN),
            ("Başlangıç", info.started if info else UNKNOWN),
            ("Hedef", info.target if info else str(getattr(getattr(rows, "integrity", None), "target", "") or UNKNOWN)),
            *fields]


def differences(before, after):
    left, right = conditions(before), conditions(after)
    return [(key, f"{left.get(key, UNKNOWN)} → {right.get(key, UNKNOWN)}")
            for key in dict.fromkeys([*left, *right]) if left.get(key, UNKNOWN) != right.get(key, UNKNOWN)]
