"""Validated scan settings shared by the terminal interface and the script planner."""
from dataclasses import dataclass
import re
from typing import Dict, List, Tuple

ENGINES = ("auto", "naabu", "rustscan", "nmap")
PORT_MODES = ("default", "top100", "well_known", "custom")
ROUTE_MODES = ("off", "screen", "report")
CHOICE_LABELS = {
    "route_mode": {"off": "Kapalı", "screen": "Yalnız ekran", "report": "Ekran + rapor"},
    "port_mode": {
        "default": "Varsayılan 38",
        "top100": "Yaygın 100",
        "well_known": "🧭 Well-known + yaygın",
        "custom": "Özel liste",
    }
}


@dataclass(frozen=True)
class ScanOptions:
    engine: str = "auto"
    port_mode: str = "default"
    ports: str = ""
    warm_arp: bool = False
    intel: bool = True
    httpx_timeout: str = "3"
    httpx_threads: str = "50"
    httpx_rate_limit: str = ""
    follow_redirects: bool = False
    rate: str = "3000"
    naabu_timeout: str = "300"
    naabu_retries: str = "1"
    naabu_hard_timeout: str = ""
    rustscan_timeout: str = "60"
    rustscan_ulimit: str = "2000"
    rustscan_batch_size: str = ""
    rustscan_scan_order: str = "serial"
    nmap_timing: str = "4"
    nmap_min_rate: str = "500"
    route_mode: str = "off"


# key -> (label, kind, choices, placeholder)
FIELD_SPECS: Dict[str, Tuple[str, str, Tuple[str, ...], str]] = {
    "route_mode": ("Ağ ve rota bilgisi", "choice", ROUTE_MODES, ""),
    "engine": ("Motor", "choice", ENGINES, ""),
    "port_mode": ("Port modu", "choice", PORT_MODES, ""),
    "ports": ("Portlar", "text", (), "varsayılan 38 port"),
    "warm_arp": ("ARP önbelleği ısıt", "toggle", (), ""),
    "intel": ("HTTPX istihbaratı", "toggle", (), ""),
    "httpx_timeout": ("HTTPX zaman aşımı (sn)", "text", (), "3"),
    "httpx_threads": ("HTTPX thread", "text", (), "50"),
    "httpx_rate_limit": ("HTTPX hız limiti", "text", (), "sınırsız"),
    "follow_redirects": ("Yönlendirme izle", "toggle", (), ""),
    "rate": ("Naabu hızı (pk/sn)", "text", (), "3000"),
    "naabu_timeout": ("Naabu timeout (ms)", "text", (), "300"),
    "naabu_retries": ("Naabu retry", "text", (), "1"),
    "naabu_hard_timeout": ("Naabu üst süre (sn)", "text", (), "otomatik"),
    "rustscan_timeout": ("RustScan süre (sn)", "text", (), "60"),
    "rustscan_ulimit": ("RustScan ulimit", "text", (), "2000"),
    "rustscan_batch_size": ("RustScan batch", "text", (), "otomatik"),
    "rustscan_scan_order": ("RustScan sırası", "choice", ("serial", "random"), ""),
    "nmap_timing": ("Nmap zamanlaması", "choice", ("0", "1", "2", "3", "4", "5"), ""),
    "nmap_min_rate": ("Nmap min hız (pk/sn)", "text", (), "500"),
}

NAABU_FIELDS = ("rate", "naabu_timeout", "naabu_retries", "naabu_hard_timeout")
RUSTSCAN_FIELDS = ("rustscan_timeout", "rustscan_ulimit", "rustscan_batch_size",
                   "rustscan_scan_order")
NMAP_FIELDS = ("nmap_timing", "nmap_min_rate")
HTTPX_FIELDS = ("httpx_timeout", "httpx_threads", "httpx_rate_limit", "follow_redirects")

# The settings dialog and both plans use the same set of shared fields.
SHARED_FLAGS = {"engine": "--engine", "port_mode": "--port-mode", "ports": "--ports",
                "naabu_hard_timeout": "--naabu-hard-timeout", "rustscan_timeout": "--rustscan-timeout"}


def shared_args(opts):
    """Serialize validated settings that apply to both T and X."""
    args = []
    for key, flag in SHARED_FLAGS.items():
        if key == "ports" and opts.port_mode != "custom":
            continue
        if key == "naabu_hard_timeout" and (opts.engine not in ("auto", "naabu") or not opts.naabu_hard_timeout):
            continue
        if key == "rustscan_timeout" and opts.engine not in ("auto", "rustscan"):
            continue
        args.extend((flag, getattr(opts, key)))
    return args


def choice_label(key, value):
    return CHOICE_LABELS.get(key, {}).get(value, value)


def sections_for(engine, port_mode="default", intel=True):
    """Return settings sections visible for the selected engine and intel state."""
    motor_fields = ["engine", "port_mode"]
    if port_mode == "custom":
        motor_fields.append("ports")
    motor_fields.append("warm_arp")
    groups: List[Tuple[str, Tuple[str, ...]]] = [
        ("MOTOR", tuple(motor_fields)),
    ]
    if engine in ("auto", "naabu"):
        groups.append(("NAABU" + (" (auto)" if engine == "auto" else ""), NAABU_FIELDS))
    if engine in ("auto", "rustscan"):
        groups.append(("RUSTSCAN" + (" (auto)" if engine == "auto" else ""), RUSTSCAN_FIELDS))
    if engine in ("auto", "nmap"):
        groups.append(("NMAP" + (" (auto)" if engine == "auto" else ""), NMAP_FIELDS))
    groups.append(("HTTPX / WEB İSTİHBARATI", ("intel",) + (HTTPX_FIELDS if intel else ())))
    groups.append(("AĞ VE RAPORLAMA", ("route_mode",)))
    return groups


def _parse_number(value, label, low, high, optional=False):
    raw = str(value).strip()
    if optional and raw == "":
        return ""
    if not re.fullmatch(r"[0-9]+", raw):
        raise ValueError(f"{label}: sayı girin.")
    number = int(raw)
    if not low <= number <= high:
        raise ValueError(f"{label}: {low}–{high} aralığında olmalı.")
    return str(number)


def _parse_ports(value):
    raw = str(value).strip()
    if not raw:
        return ""
    parts = []
    for token in raw.split(","):
        token = token.strip()
        match = re.fullmatch(r"([0-9]+)(?:-([0-9]+))?", token)
        if not match:
            raise ValueError("Portlar: 22,80,443 veya 8000-8100 gibi yazın.")
        start = int(match.group(1))
        end = int(match.group(2) or start)
        if match.group(2) is not None and start > end:
            raise ValueError("Portlar: aralığın başı sonundan küçük veya eşit olmalı.")
        if not 1 <= start <= 65535 or not 1 <= end <= 65535:
            raise ValueError("Portlar: 1–65535 aralığında olmalı.")
        parts.append(f"{start}-{end}" if match.group(2) is not None else str(start))
    return ",".join(parts)


class OptionsError(ValueError):
    pass


def validate_options(options):
    """Return normalized ScanOptions or raise a Turkish validation error."""
    if not isinstance(options, ScanOptions):
        raise OptionsError("Geçersiz tarama ayarları.")
    if options.route_mode not in ROUTE_MODES:
        raise OptionsError("Geçersiz rota bilgisi ayarı.")
    engine = str(options.engine)
    if engine not in ENGINES:
        raise OptionsError("Motor: auto, naabu, rustscan veya nmap olmalı.")
    port_mode = str(options.port_mode)
    if port_mode not in PORT_MODES:
        raise OptionsError("Port modu: default, top100, well_known veya custom olmalı.")
    scan_order = str(options.rustscan_scan_order)
    if scan_order not in ("serial", "random"):
        raise OptionsError("RustScan sırası: serial veya random olmalı.")
    timing = str(options.nmap_timing)
    if timing not in ("0", "1", "2", "3", "4", "5"):
        raise OptionsError("Nmap zamanlaması: 0–5 arasında olmalı.")
    try:
        ports = _parse_ports(options.ports)
        if port_mode == "default" and ports:
            # Backward compatibility: ports= used to imply a custom list.
            port_mode = "custom"
        elif port_mode in ("top100", "well_known"):
            ports = ""
        elif port_mode == "custom" and not ports:
            raise OptionsError("Özel port modu için port listesi girin.")
        values = dict(
            engine=engine,
            route_mode=options.route_mode,
            port_mode=port_mode,
            ports=ports,
            warm_arp=bool(options.warm_arp),
            intel=bool(options.intel),
            follow_redirects=bool(options.follow_redirects),
            httpx_timeout=_parse_number(options.httpx_timeout, "HTTPX zaman aşımı", 1, 300),
            httpx_threads=_parse_number(options.httpx_threads, "HTTPX thread", 1, 1000),
            httpx_rate_limit=_parse_number(options.httpx_rate_limit, "HTTPX hız limiti", 1, 100000, True),
            rate=_parse_number(options.rate, "Naabu hızı", 1, 100000),
            naabu_timeout=_parse_number(options.naabu_timeout, "Naabu timeout", 1, 600000),
            naabu_retries=_parse_number(options.naabu_retries, "Naabu retry", 0, 20),
            naabu_hard_timeout=_parse_number(options.naabu_hard_timeout, "Naabu üst süre", 1, 7200, True),
            rustscan_timeout=_parse_number(options.rustscan_timeout, "RustScan süre", 1, 7200),
            rustscan_ulimit=_parse_number(options.rustscan_ulimit, "RustScan ulimit", 10, 1000000),
            rustscan_batch_size=_parse_number(options.rustscan_batch_size, "RustScan batch", 1, 65535, True),
            rustscan_scan_order=scan_order,
            nmap_timing=timing,
            nmap_min_rate=_parse_number(options.nmap_min_rate, "Nmap min hız", 1, 100000),
        )
    except ValueError as exc:
        raise OptionsError(str(exc)) from None
    return ScanOptions(**values)


def option_args(options, stealth=False):
    """Translate selected settings into the script's CLI flags."""
    opts = validate_options(options)
    args = shared_args(opts)
    if opts.warm_arp or stealth:
        args += ["--warm-arp"]
    if opts.engine in ("auto", "naabu"):
        args += ["--rate", opts.rate, "--naabu-timeout", opts.naabu_timeout,
                 "--naabu-retries", opts.naabu_retries]
    if opts.engine in ("auto", "rustscan"):
        args += ["--rustscan-ulimit", opts.rustscan_ulimit,
                 "--rustscan-scan-order", opts.rustscan_scan_order]
        if opts.rustscan_batch_size:
            args += ["--rustscan-batch-size", opts.rustscan_batch_size]
    if opts.engine in ("auto", "nmap"):
        args += ["--nmap-timing", opts.nmap_timing, "--nmap-min-rate", opts.nmap_min_rate]
    if not opts.intel:
        args += ["--no-intel"]
    else:
        args += ["--httpx-timeout", opts.httpx_timeout, "--httpx-threads", opts.httpx_threads]
        if opts.httpx_rate_limit:
            args += ["--httpx-rate-limit", opts.httpx_rate_limit]
        if opts.follow_redirects:
            args += ["--httpx-follow-redirects"]
    return args
