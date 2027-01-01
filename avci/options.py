"""Validated scan settings shared by the terminal interface and the script planner."""
from dataclasses import dataclass
import re
from typing import Dict, List, Tuple

ENGINES = ("auto", "naabu", "rustscan", "nmap")
PORT_MODES = ("default", "top100", "well_known", "custom")
ROUTE_MODES = ("off", "screen", "report")
NSE_PROFILES = ("standard", "discovery", "vuln", "auth", "full")
SPEED_PROFILES = ("balanced", "aggressive", "low_trace")
CHOICE_LABELS = {
    "route_mode": {"off": "Kapalı", "screen": "Yalnız ekran", "report": "Ekran + rapor"},
    "port_mode": {
        "default": "Varsayılan 38",
        "top100": "Yaygın 100",
        "well_known": "🧭 Well-known + yaygın",
        "custom": "Özel liste",
    },
    "nse_profile": {
        "standard": "Standart",
        "discovery": "Keşif",
        "vuln": "Zafiyet",
        "auth": "Kimlik doğrulama",
        "full": "Geniş (tümü)",
    },
    "speed_profile": {
        "balanced": "Dengeli (önerilen)",
        "aggressive": "Agresif (hızlı)",
        "low_trace": "Düşük iz",
    },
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
    os_detect: bool = False
    nse_profile: str = "standard"
    speed_profile: str = "balanced"
    timeout_limits: bool = False
    workspace: str = "Varsayılan"
    save_approvals: bool = True
    recall_approvals: bool = True
    approval_days: str = "90"
    permanent_approvals: bool = False
    track_history: bool = True
    identity_suggestions: bool = True
    show_suggestions: bool = True
    report_suggestions: bool = True
    history_misses: str = "3"
    history_hours: str = "24"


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
    "os_detect": ("İşletim sistemi tespiti", "toggle", (), ""),
    "nse_profile": ("Nmap NSE profili", "choice", NSE_PROFILES, ""),
    "speed_profile": ("Tarama hız profili", "choice", SPEED_PROFILES, ""),
    "identity_suggestions": ("Alternatif kimlik eşleme", "toggle", (), ""),
    "show_suggestions": ("Adayları göster", "toggle", (), ""),
    "report_suggestions": ("Gerekçeleri raporla", "toggle", (), ""),
    "workspace": ("Çalışma ortamı", "text", (), "Varsayılan"),
    "save_approvals": ("Onayları kalıcı sakla", "toggle", (), ""),
    "recall_approvals": ("Onayları hatırla", "toggle", (), ""),
    "approval_days": ("Onay süresi (gün)", "text", (), "90"),
    "permanent_approvals": ("Süresiz hatırla", "toggle", (), ""),
    "track_history": ("Cihaz geçmişi takibi", "toggle", (), ""),
    "history_misses": ("Ardışık kayıp eşiği", "text", (), "3"),
    "history_hours": ("Süre eşiği (saat)", "text", (), "24"),
    "timeout_limits": ("Zaman aşımı sınırı", "toggle", (), ""),
}

NAABU_FIELDS = ("rate", "naabu_timeout", "naabu_retries", "naabu_hard_timeout")
RUSTSCAN_FIELDS = ("rustscan_timeout", "rustscan_ulimit", "rustscan_batch_size",
                   "rustscan_scan_order")
NMAP_FIELDS = ("nmap_timing", "nmap_min_rate")
HTTPX_FIELDS = ("httpx_timeout", "httpx_threads", "httpx_rate_limit", "follow_redirects")

# Fields whose values apply to both the normal scan (T) and the deep scan (X).
# ``os_detect`` is the exception: it only changes the deep scan and is labelled X.
SHARED_FIELDS = {
    "workspace", "save_approvals", "recall_approvals", "approval_days", "permanent_approvals",
    "identity_suggestions", "show_suggestions", "report_suggestions",
    "track_history", "history_misses", "history_hours",
    "engine", "port_mode", "ports",
    "rate", "naabu_timeout", "naabu_retries", "naabu_hard_timeout",
    "rustscan_timeout", "rustscan_ulimit", "rustscan_batch_size", "rustscan_scan_order",
    "nmap_timing", "nmap_min_rate",
    "intel", "httpx_timeout", "httpx_threads", "httpx_rate_limit", "follow_redirects",
}
DEEP_ONLY_FIELDS = {"os_detect", "nse_profile", "speed_profile", "timeout_limits"}


def httpx_args(opts):
    """Serialize HTTPX settings shared by the normal and deep scan plans."""
    if not opts.intel:
        return ["--no-intel"]
    args = ["--httpx-timeout", opts.httpx_timeout, "--httpx-threads", opts.httpx_threads]
    if opts.httpx_rate_limit:
        args += ["--httpx-rate-limit", opts.httpx_rate_limit]
    if opts.follow_redirects:
        args += ["--httpx-follow-redirects"]
    return args


def shared_args(opts, deep=False):
    """Serialize validated settings that apply to both T and X (or to X only).

    In a deep scan Nmap always runs for service analysis, so its timing and
    minimum rate are forwarded for every engine. The port-discovery engine
    keeps receiving only its own tuning fields.
    """
    args = ["--engine", opts.engine, "--port-mode", opts.port_mode]
    if opts.port_mode == "custom":
        args += ["--ports", opts.ports]
    if opts.engine in ("auto", "naabu"):
        if opts.naabu_hard_timeout:
            args += ["--naabu-hard-timeout", opts.naabu_hard_timeout]
        args += ["--rate", opts.rate, "--naabu-timeout", opts.naabu_timeout,
                 "--naabu-retries", opts.naabu_retries]
    if opts.engine in ("auto", "rustscan"):
        args += ["--rustscan-timeout", opts.rustscan_timeout,
                 "--rustscan-ulimit", opts.rustscan_ulimit,
                 "--rustscan-scan-order", opts.rustscan_scan_order]
        if opts.rustscan_batch_size:
            args += ["--rustscan-batch-size", opts.rustscan_batch_size]
    if deep or opts.engine in ("auto", "nmap"):
        args += ["--nmap-timing", opts.nmap_timing, "--nmap-min-rate", opts.nmap_min_rate]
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
    groups.append(("DERİN TARAMA", ("speed_profile", "timeout_limits", "nse_profile", "os_detect")))
    groups.append(("AĞ VE RAPORLAMA", ("track_history", "history_misses", "history_hours",
                                         "identity_suggestions", "show_suggestions", "report_suggestions",
                                         "workspace", "save_approvals", "recall_approvals", "approval_days",
                                         "permanent_approvals", "route_mode")))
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


def workspace_name(name):
    if not isinstance(name, str) or not name.strip() or len(name.strip()) > 40 or not name.isprintable():
        raise ValueError("Çalışma ortamı 1–40 karakter olmalı.")
    return name.strip()


def validate_options(options):
    """Return normalized ScanOptions or raise a Turkish validation error."""
    if not isinstance(options, ScanOptions):
        raise OptionsError("Geçersiz tarama ayarları.")
    if options.route_mode not in ROUTE_MODES:
        raise OptionsError("Geçersiz rota bilgisi ayarı.")
    engine = str(options.engine)
    if engine not in ENGINES:
        raise OptionsError("Motor: auto, naabu, rustscan veya nmap olmalı.")
    nse_profile = str(options.nse_profile)
    if nse_profile not in NSE_PROFILES:
        raise OptionsError("Nmap NSE profili: standard, discovery, vuln, auth veya full olmalı.")
    speed_profile = str(options.speed_profile)
    if speed_profile not in SPEED_PROFILES:
        raise OptionsError("Tarama hız profili: balanced, aggressive veya low_trace olmalı.")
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
            os_detect=bool(options.os_detect),
            nse_profile=nse_profile,
            speed_profile=speed_profile,
            timeout_limits=bool(options.timeout_limits),
            workspace=workspace_name(options.workspace),
            save_approvals=bool(options.save_approvals),
            recall_approvals=bool(options.recall_approvals),
            approval_days=_parse_number(options.approval_days, "Onay süresi", 1, 3650),
            permanent_approvals=bool(options.permanent_approvals),
            track_history=bool(options.track_history),
            identity_suggestions=bool(options.identity_suggestions),
            show_suggestions=bool(options.show_suggestions),
            report_suggestions=bool(options.report_suggestions),
            history_misses=_parse_number(options.history_misses, "Ardışık kayıp", 1, 1000),
            history_hours=_parse_number(options.history_hours, "Süre eşiği", 0, 87600),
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
    args += httpx_args(opts)
    return args
