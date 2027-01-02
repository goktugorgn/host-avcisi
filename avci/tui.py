"""Terminal interface for the Host Avcısı script and its saved reports."""
from dataclasses import replace
import curses
import sqlite3
import tempfile
from contextlib import nullcontext
import json
import os
import time

from . import __version__, deep, dialogs, integration, local, preferences, reachability, reports, routes, scanner, upgrade
from . import approvals, provenance
from .approvals import APPROVED, REVIEW
from .integrity import Integrity
from .identity import AMBIGUOUS, MOVED, REPLACED
from .details import device_sections
from .model import address_range, clean, compare, history_changes, scope, select
from .suggestions import POSSIBLE, propose
from .timeline import BACK, LEFT, date, timestamp
from .options import ScanOptions, choice_label
from .progress import Panel
from .roles import totals as role_totals
from .services import hint, popular_ports
from .widgets import (ACCENT, ACTIVE, DIM, ENTER, ERROR, GOOD, HEAD, LABEL, NORMAL, PANEL,
                      PORT, SELECT, WARN, Canvas, Editor, palette, width)

TABS = ("Betik", "Bulgular", "Fark", "Çıktı")
FIELDS = ("Adres", "MAC", "Üretici", "Açık portlar", "Güven", "Başlık", "TLS", "Etiketler",
          "Teknolojiler")
ASCII_LOGO = (
    "░█░█░█▀█░█▀▀░▀█▀░░░░░█▀█░█░█░█▀▀░▀█▀░█▀▀░▀█▀",
    "░█▀█░█░█░▀▀█░░█░░▄▄▄░█▀█░▀▄▀░█░░░░█░░▀▀█░░█░",
    "░▀░▀░▀▀▀░▀▀▀░░▀░░░░░░▀░▀░░▀░░▀▀▀░▀▀▀░▀▀▀░▀▀▀",
)


def _fit_widths(natural, minimum, table_width, gap=2):
    """Allocate content widths without letting columns overlap."""
    count = len(natural)
    available = table_width - count - (count - 1) * gap
    widths = list(minimum)
    extra = available - sum(widths)
    if extra < 0:
        for i in sorted(range(count), key=lambda index: widths[index], reverse=True):
            if extra >= 0:
                break
            take = min(widths[i] - 1, -extra)
            widths[i] -= take
            extra += take
        return widths
    while extra > 0:
        candidates = [i for i in range(count) if widths[i] < natural[i]]
        if not candidates:
            break
        share = max(1, extra // len(candidates))
        moved = False
        for i in candidates:
            add = min(share, natural[i] - widths[i], extra)
            if add > 0:
                widths[i] += add
                extra -= add
                moved = True
            if extra == 0:
                break
        if not moved:
            break
    return widths


def _display_change(item, ping_change):
    if item.status == REVIEW:
        return item.new.identity_reason
    if item.status == POSSIBLE:
        hint = item.new.suggestion
        return f"{hint.level} · {hint.sources[0]} → {item.ip} · {hint.reasons[0]}"
    if item.status == MOVED:
        return f"{item.old.ip} → {item.new.ip}"
    if item.status == AMBIGUOUS:
        return "Aynı MAC birden fazla IP’de"
    if item.status == REPLACED:
        return f"{item.old.mac} → {item.new.mac}"
    if item.history and item.status in (LEFT, BACK):
        if item.status == BACK:
            return f"Yeniden görüldü · Toplam {item.history.seen} kez"
        return f"{item.history.misses} kayıp · Son {date(item.history.last)}"
    if item.unavailable:
        if item.missing_record:
            return "Güncel raporda kayıt yok"
        reason = "IP kapsam dışında" if item.status == "Kapsam dışı" else "Sonuç eksik"
        return f"{item.unavailable} · {reason}"

    def value(device):
        if not device:
            return "—"
        return (device.labels.removeprefix("Ping · ") if ping_change else device.services) or "—"

    if item.http_changes:
        port, _, before, after = item.http_changes[0]
        extra = len(item.http_changes) - 1 + len(item.port_notes) + len(item.version_changes) + len(item.os_changes)
        return f"HTTP {port}  {before} → {after}" + (f"  (+{extra})" if extra else "")
    if item.port_notes:
        return " · ".join(f"{reason} {ports}" for reason, ports in item.port_notes)
    if not ping_change and (not item.old or not item.new):
        device = item.old or item.new
        if not device.ports:
            return "—"
        return ("Önce açık " if item.old else "Şimdi açık ") + device.services
    if item.version_changes and item.old.ports == item.new.ports:
        port, old, new = item.version_changes[0]
        extra = len(item.version_changes) - 1
        return f"{port}  {old or '—'} → {new or '—'}" + (f"  (+{extra})" if extra else "")
    if item.os_changes and item.old and item.new and item.old.ports == item.new.ports:
        old, new = item.os_changes[0]
        return f"İşletim sistemi  {old} → {new}"
    if not ping_change and item.old and item.new and item.old.ports == item.new.ports:
        changes = [(key, a, b) for key, a, b in zip(FIELDS, reports.cells(item.old), reports.cells(item.new))
                   if a != b]
        if changes:
            key, a, b = changes[0]
            if key == "Adres" and item.old.ip == item.new.ip:
                key, a, b = "Ad", item.old.name, item.new.name
            more = f"  (+{len(changes) - 1})" if len(changes) > 1 else ""
            return f"{key}  {a or '—'} → {b or '—'}{more}"
    return f"{value(item.old)} → {value(item.new)}"


def _vendor_name(device):
    if device.vendor and device.name and device.name.casefold() != device.vendor.casefold():
        return f"{device.vendor} / {device.name}"
    return device.vendor or device.name or "—"


def table_columns(items, table_width, diff=False, ping_report=False, ping_change=False):
    """Return (key, title, x, size) for every visible column at this width."""
    ip_natural = max([width("IP adresi")] + [width(str(item.ip)) for item in items])

    def natural(header, values):
        return max([width(header)] + [width(value) for value in values])

    specs = []
    if diff:
        statuses = [item.status for item in items]
        changes = [_display_change(item, ping_change) for item in items]
        status_width = natural("Durum", statuses)
        change_header = "Port gözlemleri" if items and all(i.port_notes and not i.http_changes for i in items) else "Önce → Şimdi"
        specs = [("ip", "IP adresi", ip_natural, ip_natural),
                 ("status", "Durum", status_width, status_width),
                 ("change", change_header, natural(change_header, changes),
                  max(12, width(change_header)))]
    elif ping_report:
        statuses = [item.labels.removeprefix("Ping · ") for item in items]
        status_width = natural("Ping sonucu", statuses)
        specs = [("ip", "IP adresi", ip_natural, ip_natural),
                 ("status", "Ping sonucu", status_width, status_width)]
    else:
        show_mac = table_width >= 72
        show_labels = table_width >= 96
        vendors = [_vendor_name(item) for item in items]
        ports = [item.services or "—" for item in items]
        labels = [item.labels or "—" for item in items]
        specs = [("ip", "IP adresi", ip_natural, ip_natural),
                 ("vendor", "Üretici / Ad", natural("Üretici / Ad", vendors),
                  max(12, width("Üretici / Ad")))]
        if show_mac:
            specs.append(("mac", "MAC", 17, 17))
        specs.append(("ports", "Açık portlar", natural("Açık portlar", ports),
                      max(12, width("Açık portlar"))))
        if show_labels:
            specs.append(("labels", "Etiketler", natural("Etiketler", labels),
                          max(12, width("Etiketler"))))

    widths = _fit_widths([spec[2] for spec in specs], [spec[3] for spec in specs], table_width)
    columns, x = [], 0
    for i, (key, title, _natural, _minimum) in enumerate(specs):
        last = i == len(specs) - 1
        size = table_width - x if last else widths[i] + 1
        columns.append((key, title, x, size))
        x += size + (0 if last else 2)
    return columns


class App:
    def __init__(self, path=None, *, settings_path=None):
        self.folder = integration.default_folder()
        self.notifications, self.progress = False, True
        self.stealth = False
        self.settings_path = settings_path
        self.approval_file = (settings_path or preferences.settings_path()).with_name("identity.db")
        self.update_checked = False
        self.pending_update = None
        self.restart_required = False
        self.page = 1
        self.route_preview = None
        self.options = ScanOptions()
        self.source, self.reference = None, None
        self.confirmed = {}
        self.checked = None
        self.deep_report, self.deep_hosts, self.deep_target = None, {}, None
        self.devices, self.baseline = [], []
        self.network = None
        self.inputs = [Editor(limit=32), Editor(limit=15)]
        self.auto_mask = False
        self.tab = self.focus = self.row = self.format = 0
        self.message, self.error = "", False
        if self.settings_path is not None:
            self.update_checked, self.pending_update = upgrade.last_check(self.settings_path)
            try:
                self.options = preferences.load(self.settings_path)
            except (OSError, ValueError) as exc:
                self.notice(f"Ayarlar okunamadı. Varsayılanlar kullanılıyor · {exc}", True)

        if path:
            self.open_file(path)
        else:
            self.refresh()

    @property
    def has_data(self):
        return self.source is not None or self.checked is not None or self.deep_target is not None

    @property
    def source_name(self):
        if self.checked:
            return f"Ping · {self.checked}"
        if self.deep_target:
            return f"Derin tarama · {self.deep_target}"
        return clean(self.source.name) if self.source else "Betik raporu seçilmedi"

    def preview(self, network, *, refresh=False):
        if self.options.route_mode == "off" or network is None:
            return None
        if refresh or not self.route_preview or self.route_preview.target != str(network):
            self.route_preview = routes.snapshot(network)
        return self.route_preview

    def route_details(self):
        if self.options.route_mode == "off":
            self.notice("A · Ağ ve rota bilgisi kapalı.")
            return
        if self.tab == 0:
            route = self.preview(self.draft(), refresh=True)
            title = "Ağ ve rota   /   Güncel sistem rotası"
        elif self.tab == 2 and self.reference:
            lines = []
            for name, report in (("Önceki", self.baseline), ("Güncel", self.devices)):
                stored = getattr(report, "route", None)
                lines.append((name, stored.brief if stored else "Kayıt yok"))
                health = getattr(report, "health", None)
                lines.extend(health.details() if health else [("Ağ sağlığı", "Kayıt yok")])
                if stored:
                    lines.extend(stored.details())
            dialogs.details(self.screen, "Ağ ve rota   /   Rapor karşılaştırması", lines)
            return
        else:
            route = getattr(self.devices, "route", None)
            title = "Ağ ve rota   /   Tarama başlangıcı"
        health = getattr(self.devices, "health", None) if self.tab else None
        if not route and not health:
            self.notice("Önce hedef girin." if self.tab == 0 else "Bu raporda rota kaydı yok.")
            return
        lines = health.details() if health else []
        lines.extend(route.details() if route else [("Rota ayrıntıları", "Kayıt yok")])
        dialogs.details(self.screen, title, lines)

    def export_inventory(self, devices):
        route = getattr(devices, "route", None)
        hide = not self.options.identity_suggestions or not self.options.report_suggestions
        health = getattr(devices, "health", None)
        if (self.options.route_mode == "report" or not (route or health)) and not hide:
            return devices
        data = select(devices, None)
        if self.options.route_mode != "report":
            data.route = None
            if health:
                data.health = health.summary_only()
        if hide:
            data[:] = [replace(d, suggestion=None) if d.suggestion else d for d in data]
        return data

    def confirm_network_health(self, network, route):
        health = routes.assess_health(network, route)
        if not health.inconsistent:
            return health
        issue = health.second or route
        warning = (f"Yerel ağ   {health.local_network}",
                   f"Örnek IP   {issue.address} · {routes.KINDS[issue.kind]}",
                   f"Arayüz     {issue.interface or '—'} · Ağ geçidi {issue.gateway or '—'}",
                   "MAC bilgileri eksik olabilir. VPN veya özel rota olabilir.",
                   "Ağ ayarları değiştirilmeyecek.")
        if dialogs.choose(self.screen, "Ağ sağlığı · Yerel rota tutarsızlığı",
                          ["İptal et", "Taramaya devam et"], notes=warning) == 1:
            return replace(health, continued=True)
        self.notice("Tarama iptal edildi. Önceki sonuçlar korundu.")
        return None

    def ping(self):
        network = self.draft()
        route = self.preview(network, refresh=True)
        if route and route.kind in ("routed", "tunnel", "blocked", "missing"):
            raise ValueError("P yalnızca doğrudan bağlı yerel ağlarda çalışır. V · Rota")

        health = self.confirm_network_health(network, route)
        if health is None:
            return
        info = provenance.ping_info(network, self.options, self.progress, self.notifications)
        panel = Panel(time.monotonic(), verbose=self.progress)

        def progress(interface, total, results):
            if route and route.interface and route.interface != interface:
                raise ValueError("Ping arayüzü ve sistem rotası farklı. V · Rota")
            return panel.ping(self.screen, network, interface, total, results, route)

        self.screen.timeout(0)
        try:
            devices = reachability.check(network, progress)
        finally:
            self.screen.timeout(-1)
        if devices is None:
            self.notice("Ping iptal edildi. Önceki sonuçlar korundu.")
            return
        devices.scan_info = info
        devices.health = health
        if route:
            devices.route = route
        self.confirmed.clear()
        self.source, self.checked = None, network
        self.deep_report, self.deep_hosts, self.deep_target = None, {}, None
        self.reference, self.baseline = None, []
        self.network, self.devices = network, devices
        self.refresh()
        self.switch(1)
        self.notice(reachability.summary(devices), all(d.labels == reachability.FAILED for d in devices))

    def toggle_stealth(self):
        self.stealth = not self.stealth
        if self.stealth:
            self.notice("Düşük Trafik Modu açık  ·  Yalnızca T ile yapılan ağ taramasında")
        else:
            self.notice("Düşük Trafik Modu kapalı  ·  Ağ taraması normal ayarlarla çalışır")

    def scan(self):
        self.run_plan(scanner.scan_plan(self.draft(), self.stealth, self.options))

    def settings(self):
        result = dialogs.scan_settings(self.screen, self.options)
        if result is not None:
            if self.options.route_mode == "off" and result.route_mode != "off" and self.auto_mask:
                self.inputs[1] = Editor(limit=15)
                self.auto_mask = False
            self.route_preview = None
            changed_workspace = self.options.workspace != result.workspace
            self.options = result
            if changed_workspace:
                self.reference, self.baseline = None, []
                self.confirmed.clear()
            self.refresh()
            if self.settings_path is not None:
                try:
                    preferences.save(self.settings_path, result)
                except (OSError, ValueError) as exc:
                    self.notice(f"Ayarlar kaydedilemedi. Yalnızca bu oturumda geçerli · {exc}", True)
                    return
            status = choice_label("route_mode", result.route_mode)
            self.notice(f"Motor: {result.engine}  ·  V Rota: {status}  ·  A Ayarlar")

    def selected_ip(self):
        if self.tab == 1 and self.rows:
            return str(self.rows[self.row].ip)
        if self.tab == 2 and self.changes:
            return str(self.changes[self.row].ip)
        return None

    def deep_scan(self):
        ip = self.selected_ip()
        if ip is None:
            network = self.draft()
            if network is None:
                raise ValueError("Derin tarama için IP/CIDR girin veya bir kayıt seçin.")
            ip = str(network.network_address) if network.prefixlen == 32 else str(network)
        password = None
        if scanner.needs_password():
            password = dialogs.password(self.screen, "sudo yetkisi",
                                        f"Derin tarama  ·  {ip}  ·  sudo parolası gerekli")
            if password is None:
                self.notice("Derin tarama iptal edildi. Önceki sonuçlar korundu.")
                return
        self.run_plan(scanner.deep_plan(ip, password, self.options))

    def scan_tick(self, plan, output, started, panel=None):
        panel = panel or Panel(started, plan, self.progress)
        route = self.route_preview if plan.options.route_mode != "off" else None
        return panel.scan(self.screen, output, route)

    def run_plan(self, plan):
        network = scope(plan.target)
        route = self.preview(network, refresh=True)
        if route:
            if route.kind in ("missing", "blocked"):
                raise ValueError("Hedef için kullanılabilir sistem rotası yok. V · Rota")
            if (self.tab == 0 and self.auto_mask and route.kind != "direct"
                    and scope(plan.target).prefixlen < 32):
                raise ValueError("Rota değişti. Otomatik maske yerine kapsamı doğrulayın.")
            if plan.stealth and route.kind in ("tunnel", "routed"):
                raise ValueError("Düşük Trafik Modu uzak rotada ARP ile doğrulanamaz. V · Rota")
        health = self.confirm_network_health(network, route)
        if health is None:
            return
        if not plan.deep:
            include_route = self.options.route_mode == "report" and route is not None
            saved_health = health if include_route else health.summary_only()
            plan = replace(plan, report_health=json.dumps(saved_health.record()),
                           report_route=json.dumps(route.record()) if include_route else "")
        plan = replace(plan, notifications=self.notifications)
        started = time.monotonic()
        self.screen.timeout(0)
        try:
            with tempfile.TemporaryDirectory() if self.progress else nullcontext() as folder:
                if folder:
                    plan = replace(plan, progress_dir=folder)
                panel = Panel(started, plan, self.progress)
                result = scanner.run(plan, lambda output: self.scan_tick(plan, output, started, panel),
                                     on_start=panel.attach)
        finally:
            self.screen.timeout(-1)
        if result.cancelled:
            self.notice(f"{plan.label} iptal edildi. Önceki sonuçlar korundu.")
            return
        if result.returncode != 0:
            detail = scanner.tail(result.output) or "Betik çıktı vermedi."
            self.notice(f"{plan.label} başarısız. Önceki sonuçlar korundu.", True)
            dialogs.details(self.screen, f"{plan.label}   /   Başarısız", [
                ("Hedef", plan.target), ("Mod", plan.label), ("Seçilen motor", plan.engine or "auto"),
                ("Çıkış kodu", str(result.returncode)), ("Çıktı", detail)])
            return
        if plan.deep:
            try:
                report = deep.parse_payload(result.output)
                devices = deep.devices_from_report(report)
                devices.deep_settings = plan.deep_settings
                partial = bool(devices.unconfirmed) or report.get("incomplete")
                devices.integrity = replace(Integrity.finished(plan.target, partial),
                                            history_enabled=self.options.track_history, workspace=self.options.workspace)
                devices.route = route
                devices.health = health
                devices.timeline = integration.capture_history(devices, self.options, integration.default_folder(),
                                                               approval_file=self.approval_file)
            except ValueError as exc:
                self.notice(f"Derin tarama çıktısı okunamadı: {exc}", True)
                dialogs.details(self.screen, f"Derin tarama   /   {plan.target}", [
                    ("Hedef", plan.target),
                    ("Çıktı", scanner.tail(result.output) or "Betik çıktı vermedi.")])
                return
            self.confirmed.clear()
            self.source, self.checked = None, None
            self.deep_report, self.deep_target = report, plan.target
            self.deep_hosts = deep.hosts_by_ip(report)
            self.network, self.devices = scope(plan.target), devices
            save_error = None
            try:
                self.source = reports.save(integration.default_folder(), "CSV", self.export_inventory(devices),
                                           network=self.network, script=True)
            except (OSError, ValueError) as exc:
                save_error = exc
            self.reference, self.baseline = None, []
            self.refresh()
            self.tab, self.focus, self.row = 1, 0, 0
            if save_error is not None:
                self.notice(f"F4 ile yeniden kaydedin · {save_error}", True)
            else:
                timeouts = sum(1 for host in devices.unconfirmed if host.get("timed_out"))
                outcome = "Kısmi sonuç" if Integrity.of(devices).state == "partial" else "Derin tarama tamamlandı"
                if timeouts:
                    outcome += f" · {timeouts} zaman aşımı"
                self.notice(f"{outcome}  ·  {len(self.rows)} cihaz  ·  "
                            f"{self.total} açık port  ·  {clean(self.source.name)}")
                self.review_notice()
            return
        path = scanner.saved_report(result.output)
        if path is None:
            self.notice("Betik CSV raporu doğrulanamadı. Önceki sonuçlar korundu.", True)
            dialogs.details(self.screen, f"{plan.label}   /   Rapor bulunamadı", [
                ("Hedef", plan.target), ("Çıktı", scanner.tail(result.output) or "Betik çıktı vermedi.")])
            return
        try:
            self.open_file(path)
            # Only screen mode omits route details from the newly loaded CSV.
            if route and self.options.route_mode == "screen":
                self.devices.route = route
                self.devices.health = health
                self.refresh()
        except (OSError, ValueError, RuntimeError) as exc:
            self.notice(f"Tarama raporu okunamadı: {exc}", True)
            return
        outcome = "Kısmi sonuç" if Integrity.of(self.devices).state == "partial" else f"{plan.label} tamamlandı"
        self.notice(f"{outcome}  ·  {len(self.rows)} kayıt  ·  {clean(path.name)}")
        self.review_notice()

    def review_notice(self):
        count = sum(d.identity_source == REVIEW for d in self.devices)
        if getattr(self.devices, "identity_warning", ""):
            self.notice(self.devices.identity_warning, True)
        elif count:
            self.notice(f"{count} kimlik için yeniden onay gerekli · F3 → Enter / J", True)

    def busy(self, message):
        if self.progress and hasattr(self, "screen"):
            c = Canvas(self.screen)
            c.put(2, 0, "HOST AVCISI   /   host_avcisi.sh", ACCENT)
            c.put(4, 0, message)
            c.show()

    def saved_reports(self, latest=False):
        if self.tab == 0:
            self.apply()
        paths = integration.history(workspace=self.options.workspace)
        if not paths:
            self.notice(f"Betik CSV'si bulunamadı · {integration.default_folder()} · O Dosya aç", True)
            return
        index = 0 if latest else dialogs.choose(self.screen, "Betik raporları   /   Yeniden eskiye",
                                                [clean(p.name) for p in paths])
        if index is not None:
            self.open_file(paths[index])

    def scan_details(self):
        if not self.has_data:
            self.notice("Önce bir rapor açın.")
            return
        lines = []
        if self.tab == 2 and self.reference:
            changes = provenance.differences(self.baseline, self.devices)
            lines.append(("Karşılaştırma", "Tarama koşulları farklı veya eksik. Bulgular etkilenebilir." if changes
                          else "Kayıtlı ayarlarda fark yok. Bilinmeyen değerler karşılaştırılamaz."))
            lines.extend(("Fark", f"{key} · {value}") for key, value in changes)
            lines.append(("Önceki rapor", clean(self.reference.name)))
            lines.extend(provenance.details(self.baseline))
        lines.append(("Güncel rapor", self.source_name))
        lines.extend(provenance.details(self.devices))
        # Long option labels would overlap the fixed value column.
        display = [(label, value) if width(label) <= 16 else ("", f"{label} · {value}")
                   for label, value in lines]
        dialogs.details(self.screen, "Tarama kimliği ve ayarları", display)

    def dashboard(self):
        if self.tab == 0:
            self.apply()
        if not self.has_data:
            self.saved_reports(latest=True)
            if not self.has_data:
                return
        metrics = getattr(self.rows, "metrics", None)
        measurements = [("Tarama · H", provenance.brief(self.rows))]
        if metrics:
            measurements.extend(metrics.details())
        if getattr(self.rows, "deep_settings", None):
            measurements.append(("Derin tarama", self.rows.deep_settings.label))
        health = getattr(self.rows, "health", None)
        if health and self.options.route_mode != "off":
            measurements.extend(health.details())
        elif health:
            measurements.extend(health.summary_only().details())
        else:
            measurements.append(("Ağ sağlığı", "Kayıt yok"))
        if self.options.route_mode != "off" and getattr(self.rows, "route", None):
            measurements.extend(self.rows.route.details())
        if self.ping_report:
            ok, silent, failed = reachability.counts(self.rows)
            dialogs.details(self.screen, "Ping   /   Erişilebilirlik", [
                ("Kaynak", self.source_name), ("Adres", str(len(self.rows))),
                ("Yanıt var", str(ok)), ("Yanıt yok", str(silent)), ("Hata", str(failed)), *measurements,
                ("Not", "Yanıt alamamak cihazın kapalı olduğunu göstermez. ICMP engellenmiş olabilir.")])
            return
        count, ports, *categories = reports.summary(self.rows)
        values = [("Dosya", self.source_name), ("IP filtresi", str(self.network or "Tüm kayıtlar")),
                  ("Cihaz", str(count)), ("Açık port", str(ports)), *measurements]
        values.extend(Integrity.of(self.rows).details(self.rows))
        if self.rows.timeline:
            states = [self.rows.timeline.status(e) for e in self.rows.timeline.entries.values()]
            values.extend((status, str(states.count(status))) for status in (LEFT, BACK, MOVED, AMBIGUOUS))
        candidates = sum(c.status == POSSIBLE for c in self.changes)
        if candidates:
            values.append(("Kimlik önerileri", str(candidates)))
        if self.reference:
            missing = sum(c.missing_record for c in self.changes)
            values.append(("Fark · kaydı olmayan", str(missing)))
        values.extend((name, str(n)) for name, n in zip(reports.CATEGORIES.values(), categories))
        if self.rows:
            values.append(("🏷️ Olası roller", "Bir cihaz birden fazla rol üstlenebilir."))
            values.extend((f"{n} cihaz", role) for role, n in role_totals(self.rows))
        popular = popular_ports(self.rows)
        if popular:
            values.append(("📊 TCP", "En sık görülen portlar · Olası servisler · İlk 100"))
            values.extend((f"{port}/tcp", f"{n} cihaz · {hint(port)}") for port, n in popular)
        if getattr(self.rows, "unconfirmed", ()):
            values.append(("Doğrulanamadı", "Bu adresler cihaz sayısına dahil edilmedi."))
            values.extend(deep.unconfirmed_rows(self.rows))
        dialogs.details(self.screen, "Host Avcısı   /   Altyapı özeti", values)

    def vendor(self):
        initial = self.rows[self.row].mac if self.tab == 1 and self.rows else ""
        dialogs.mac_lookup(self.screen, initial, integration.lookup)

    def update(self):
        choice = dialogs.choose(self.screen, "IEEE üretici listesi   /   " + integration.database_info(),
                                ["Geri dön", "IEEE'den indir ve mac-vendor.txt dosyasını güncelle"])
        if choice == 1:
            self.busy("IEEE listesi indiriliyor ve denetleniyor…")
            self.notice(integration.update_database())

    def upgrade_app(self, *, first=False):
        if self.restart_required:
            self.notice("Güncelleme tamamlandı. Uygulamayı yeniden açın.")
            return
        if self.pending_update:
            if self.confirm_upgrade(allow_recheck=True):
                self.check_upgrade()
            return
        choice = dialogs.choose(self.screen, "GitHub’da güncelleme kontrol edilsin mi?",
                                ["Hayır", "Evet, yalnızca commit ve sürüm bilgisini kontrol et"])
        if first and choice is not None:
            marker = self.settings_path.with_name("update-asked")
            try:
                marker.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                marker.touch(mode=0o600, exist_ok=False)
            except FileExistsError:
                pass
            except OSError:
                self.notice("İlk açılış tercihi kaydedilemedi.", True)
        if choice == 1:
            self.check_upgrade()

    def check_upgrade(self):
        self.busy("GitHub · main dalı kontrol ediliyor…")
        self.pending_update = upgrade.check(settings_path=self.settings_path)
        self.update_checked = True
        if not self.pending_update:
            self.notice("Host Avcısı güncel.")
            return
        self.confirm_upgrade()

    def confirm_upgrade(self, *, allow_recheck=False):
        """Return True only when the user requests a fresh GitHub check."""
        update = self.pending_update
        options = ["Şimdi değil", f"Güncelle · {update.summary}"]
        if allow_recheck:
            options.append("GitHub’da yeniden kontrol et")
        choice = dialogs.choose(self.screen, "Uygulama güncelle · Sonrasında yeniden açın", options)
        if choice == 1:
            self.busy("Host Avcısı güncelleniyor…")
            self.notice(update.apply())
            self.pending_update = None
            self.restart_required = True
        return choice == 2

    def toggle_notifications(self):
        self.notifications = not self.notifications
        self.notice("Rapor kaydında masaüstü bildirimi " + ("açık" if self.notifications else "kapalı"))

    def toggle_progress(self):
        self.progress = not self.progress
        self.notice("İşlem durumu ayrıntıları " + ("gösterilecek" if self.progress else "gizlenecek"))

    def actions(self):
        return [
            ("s", "Son betik raporu", lambda: self.saved_reports(latest=True)),
            ("g", "Rapor geçmişi", self.saved_reports),
            ("d", "Altyapı özeti", self.dashboard),
            ("m", "MAC üreticisi", self.vendor),
            ("u", "OUI güncelle", self.update),
            ("n", "Kayıt bildirimi   " + ("Açık" if self.notifications else "Kapalı"), self.toggle_notifications),
            ("i", "İşlem durumu      " + ("Açık" if self.progress else "Kapalı"), self.toggle_progress),
            ("t", "Ağ tara", self.scan),
            ("z", "Düşük Trafik Modu " + ("Açık" if self.stealth else "Kapalı"), self.toggle_stealth),
            ("x", "Derin tarama", self.deep_scan),
            ("y", "Güncelle", self.upgrade_app),
            ("c", "Cihaz kimlikleri", self.identities),
        ]

    def refresh(self):
        self.rows = select(self.devices, self.network)
        if not self.options.track_history:
            self.rows.timeline = None
        elif self.rows.timeline:
            self.rows.timeline = self.rows.timeline.configured(self.options)
        self.ping_report = reachability.is_report(self.devices)
        self.total = sum(len(d.ports) for d in self.rows)
        enabled = self.options.identity_suggestions and not self.ping_report
        show = enabled and self.options.show_suggestions
        if self.reference:
            hints = propose(self.baseline, self.devices) if enabled else {}
            if self.network:
                hints = {ip: h for ip, h in hints.items() if all(a in self.network for a in h.sources)}
            self.changes = compare(select(self.baseline, self.network), self.rows,
                                   suggestions=hints, confirmed=self.confirmed)
            moves = {c.ip: c.old.ip for c in self.changes if c.status == MOVED}
            pending = {c.ip: c.new.suggestion for c in self.changes if c.status == POSSIBLE}
            self.rows[:] = [replace(d, previous_ip=moves.get(d.ip), suggestion=pending.get(d.ip))
                            for d in self.rows]
        else:
            if not enabled or not self.options.track_history:
                self.rows[:] = [replace(d, suggestion=None) if d.suggestion else d for d in self.rows]
            self.changes = history_changes(self.rows)
        if not show:
            self.changes = [replace(c, status="Eklendi", new=replace(c.new, suggestion=None))
                            if c.status == POSSIBLE else c for c in self.changes
                            if self.reference or c.status != POSSIBLE]
        self.row = 0

    def identities(self):
        try:
            while True:
                records = approvals.records(self.approval_file, self.options.workspace)
                labels, details = [], []
                for row in records:
                    ip, entry, sig = approvals.unpack(row)
                    name = clean(sig["host"] or sig["tls"])
                    expires = date(row["expires"]) if row["expires"] else "Süresiz"
                    state = REVIEW if row["review"] else (
                        "Süresi doldu" if row["expires"] and row["expires"] <= time.time() else "Aktif")
                    labels.append(f"{name} · {ip} · {state}")
                    details.append([("Ortam", self.options.workspace), ("Kimlik", row["id"]),
                                    ("Ad", name), ("Son IP", str(ip)), ("Durum", state),
                                    ("Onay", date(row["approved"])), ("Bitiş", expires),
                                    ("Uyarı", clean(row["review"]) or "—"), *entry.details()])
                action = dialogs.identities(self.screen, self.options.workspace, labels)
                if action is None:
                    return
                index, operation = action
                if operation == "detail":
                    dialogs.details(self.screen, "Cihaz kimliği", details[index])
                    continue
                delete = operation == "d"
                label = "Kalıcı onayı sil" if delete else "Onay süresini yenile"
                if dialogs.choose(self.screen, labels[index], ["Vazgeç", label]) == 1:
                    approvals.manage(self.approval_file, self.options, records[index]["id"], delete)
        except (sqlite3.Error, OSError, ValueError, KeyError, TypeError) as exc:
            self.notice(f"Kimlik hafızası açılamadı · {exc}", True)

    def review_identity(self, item):
        device = item.new
        if (not device.identity_id or not self.options.save_approvals or not self.rows.timeline
                or Integrity.of(self.devices).workspace != self.options.workspace):
            self.notice("Tek kimlik ve aynı çalışma ortamı gerekli. C ile inceleyin.")
            return
        try:
            saved = next((r for r in approvals.records(self.approval_file, self.options.workspace)
                          if r["id"] == device.identity_id), None)
            if not saved:
                self.notice("Onay kaydı bulunamadı.", True)
                return
            previous_ip, _, old = approvals.unpack(saved)
            current = approvals.signature(device)
            fields = {"host": "Hostname", "mac": "MAC", "tls": "TLS adı", "os": "İşletim sistemi"}
            changes = [(label, f"{clean(old[k]) or '—'} → {clean(current[k]) or '—'}")
                       for k, label in fields.items() if old[k] or current[k]]
            dialogs.details(self.screen, "Yeniden onay · " + self.options.workspace,
                            [("Önceki → Şimdi", f"{previous_ip} → {device.ip}"),
                             ("Gerekçe", device.identity_reason), *changes])
            if dialogs.choose(self.screen, f"{self.options.workspace} · {device.ip}",
                              ["Ayrı tut", "Bu kimliği yeniden onayla ve geçmişi bağla"]) != 1:
                return
            updated, old_ip = approvals.reapprove(self.approval_file, self.options, self.devices, device)
        except (ValueError, OSError, sqlite3.Error) as exc:
            self.notice(f"Onay uygulanmadı · {exc}", True)
            return
        self.devices.timeline = updated
        self.devices[:] = [replace(d, identity_source=APPROVED, identity_reason="", suggestion=None,
                                   previous_ip=old_ip if old_ip != d.ip else None) if d.ip == item.ip else d
                           for d in self.devices]
        if old_ip != item.ip:
            self.confirmed[item.ip] = old_ip
        self.refresh()
        self.notice("Kimlik yeniden onaylandı. F4 ile yeni kopya kaydedebilirsiniz.")

    def confirm_identity(self):
        if self.changes and self.changes[self.row].status == REVIEW:
            return self.review_identity(self.changes[self.row])
        if not self.changes or self.changes[self.row].status != POSSIBLE:
            return
        item = self.changes[self.row]
        hint = item.new.suggestion
        if not hint.reviewable or not self.rows.timeline:
            self.notice("Tek aday ve kayıtlı cihaz geçmişi gerekli. Geçmişler ayrı kaldı.")
            return
        origin = hint.sources[0]
        if (any(d.ip == origin for d in self.devices)
                or any(h["ip"] == str(origin) for h in self.devices.unconfirmed)):
            self.notice("Önceki IP için de güncel kayıt var. Geçmişler ayrı kaldı.")
            return
        if Integrity.of(self.devices).workspace != self.options.workspace:
            self.notice("Önce A ile raporun çalışma ortamını seçin.", True)
            return
        persist = self.options.save_approvals and self.settings_path is not None
        duration = "süresiz" if self.options.permanent_approvals else f"{self.options.approval_days} gün"
        label = f"Birleştir ve hatır · {duration}" if persist else "Yalnız bu oturumda birleştir"
        choice = dialogs.choose(self.screen, f"{origin} → {item.ip} · {self.options.workspace}",
                                ["Ayrı tut", label])
        if choice != 1:
            self.notice("Geçmişler ayrı kaldı.")
            return
        try:
            updated = self.devices.timeline.join_confirmed(origin, item.ip)
            key = approvals.save(self.approval_file, self.options, self.devices, item.new, updated) if persist else ""
        except (ValueError, sqlite3.Error, OSError) as exc:
            self.notice(str(exc), True)
            return
        self.devices.timeline = updated
        self.confirmed[item.ip] = origin
        self.devices[:] = [replace(d, suggestion=None, previous_ip=origin, identity_source=APPROVED, identity_id=key) if d.ip == item.ip else d
                           for d in self.devices]
        self.refresh()
        self.notice(f"Onay kaydedildi · {self.options.workspace} · {duration}" if persist else
                    "Geçmişler bu oturumda birleşti. F4 ile yeni rapora kaydedin.")

    def open_file(self, path, reference=False):
        self.busy("Rapor okunuyor…")
        devices = reports.load(path)
        if reference and Integrity.of(devices).workspace != Integrity.of(self.devices).workspace:
            raise ValueError("Farklı çalışma ortamları karşılaştırılamaz.")
        self.confirmed.clear()
        if reference:
            self.reference, self.baseline = path, devices
        else:
            if self.options.track_history and timestamp(path) is not None:
                if devices.timeline is None:
                    devices.timeline = integration.capture_history(devices, self.options, path.parent, timestamp(path))
                elif self.options.identity_suggestions and not self.options.report_suggestions:
                    # Keep on-screen suggestions available when the saved CSV omits them.
                    integration.capture_history(devices, self.options, path.parent, timestamp(path), hints_only=True)
            if self.reference and Integrity.of(devices).workspace != Integrity.of(self.baseline).workspace:
                self.reference, self.baseline = None, []
            self.source, self.devices = path, devices
            self.checked = None
            self.deep_target = None
            self.deep_hosts = {str(d.ip): d.deep_host for d in devices if d.deep_host is not None}
            self.deep_report = {"hosts": list(self.deep_hosts.values())} if self.deep_hosts else None
        self.refresh()
        self.switch(2 if reference else 1)
        self.notice(f"{len(devices)} kayıt okundu  ·  {clean(path.name)}")

    def notice(self, text, error=False):
        self.message, self.error = clean(text), error

    def draft(self):
        return scope(*(item.value for item in self.inputs))

    def apply(self):
        network = self.draft()
        if network != self.network:
            self.network = network
            self.refresh()

    def switch(self, tab):
        if self.tab == 0:
            self.apply()
        self.tab, self.focus, self.row = tab, 0, 0

    def pick(self, reference=False):
        if self.tab == 0:
            self.apply()
        if reference and not self.has_data:
            self.notice("Önce güncel raporu açın.", True)
            return
        start = self.source.parent if self.source else self.folder
        path = dialogs.browse(self.screen, start, "Önceki raporu seç" if reference else "Rapor aç   /   CSV veya JSON")
        if path:
            self.open_file(path, reference)

    def use_local(self):
        choices = local.interfaces()
        if not choices:
            raise ValueError("Kullanılabilir IPv4 ağ arayüzü yok.")
        index = dialogs.choose(self.screen, "Ağ arayüzü   /   Yerel adres seç",
                               [f"{name:<14}  {ip}/{mask}" for name, ip, mask in choices])
        if index is not None:
            name, ip, mask = choices[index]
            self.inputs = [Editor(ip, 32), Editor(mask, 15)]
            self.auto_mask = False
            self.apply()
            self.focus = 2
            route = self.preview(self.network, refresh=True)
            if route and route.interface and route.interface != name:
                self.notice(f"L seçimi {name} · Örnek IP rotası {route.interface} · V Ayrıntı", True)
            else:
                self.notice(f"{name} · {self.network} · L yalnızca adres ve maske seçer.")

    def apply_scope(self):
        self.apply()
        self.focus = 3
        if not self.has_data:
            self.saved_reports(latest=True)
            return
        self.switch(1)
        self.notice(f"Kapsam  ·  {self.network or 'Tüm kayıtlar'}  ·  {len(self.rows)} kayıt")

    def autofill_mask(self, *, typing=False):
        value = self.inputs[0].value.strip()
        if not value or "/" in value or self.inputs[1].value.strip():
            return False
        route = None
        if self.options.route_mode != "off":
            try:
                route = self.preview(scope(value), refresh=True)
            except ValueError:
                return False
            if route.kind != "direct":
                self.notice("Tek IP korundu · Alt ağ için maskeyi açıkça girin.")
                return False
        prefix, source = local.suggest_prefix(value, route.interface if route else None)
        if not prefix or (typing and int(prefix) < 24):
            return False
        self.inputs[1] = Editor(prefix, 15)
        self.auto_mask = True
        self.notice(f"Alt ağ /{prefix} otomatik dolduruldu · {source}")
        return True

    def clear_scope(self):
        self.inputs = [Editor(limit=32), Editor(limit=15)]
        self.auto_mask = False
        self.apply()
        self.focus = 0
        self.notice("IP filtresi kaldırıldı.")

    def draw_update_status(self, c):
        if self.restart_required:
            label, color = "Yeniden açın", GOOD
        elif self.pending_update:
            color = WARN
            if self.pending_update.version:
                number = f"v{self.pending_update.version}"
                available = c.w - width(ASCII_LOGO[1]) - 1
                label = next(text for text in (f"Güncel sürüm {number}", f"Yeni {number}", number)
                             if width(text) <= available)
            else:
                label = f"Commit {self.pending_update.target[:8]}"
        elif self.update_checked:
            label, color = "Güncel", GOOD
        else:
            return
        c.put(1, c.w - width(label), label, color, bold=True)

    def header(self, c):
        for row, logo in enumerate(ASCII_LOGO):
            c.put(row, 0, logo, HEAD, min(width(logo), c.w), True)
        version = f"v{__version__}  ·  UTF-8"
        if width(ASCII_LOGO[0]) + 1 + width(version) > c.w:
            version = f"v{__version__}"
        c.put(0, c.w - width(version), version, HEAD)
        self.draw_update_status(c)
        c.put(3, 0, "HOST AVCISI", ACCENT, bold=True)
        if self.options.route_mode == "off":
            c.put(3, 16, "local network console", DIM)
        else:
            route = getattr(self.devices, "route", None)
            if self.tab == 0:
                try:
                    route = self.preview(self.draft())
                except ValueError:
                    route = None
            health = getattr(self.devices, "health", None) if self.tab else None
            if health and health.inconsistent:
                c.put(3, 14, "V Rota · " + health.brief, ERROR, c.w - 14)
            else:
                info = route.brief if route else ("Hedef girin" if self.tab == 0 else "Kayıt yok")
                c.put(3, 14, "V Rota · " + info, ACCENT, c.w - 14)
        x = 0
        for i, title in enumerate(TABS):
            shortcut = f"F{i+1}/{('K', 'E', 'F', 'R')[i]}" if c.w >= 70 else f"F{i+1}"
            label = f" {shortcut} {title} "
            c.put(4, x, label, ACTIVE if i == self.tab else DIM, bold=i == self.tab)
            x += width(label) + 1
        c.rule(5)
        c.rule(c.height - 5)
        stats = reachability.summary(self.rows) if self.ping_report else f"{len(self.rows)} cihaz   ·   {self.total} açık port"
        status = self.message or f"{self.source_name}   ·   {stats}"
        c.put(c.height - 4, 0, status, ERROR if self.error else ACCENT)
        if self.tab in (1, 2):
            hint = "↑↓ Seç  Enter Detay  H Tarama  D Özet  M MAC  B Önceki  R Çıktı"
            if self.tab == 2 and self.changes and self.changes[self.row].status in (POSSIBLE, REVIEW):
                hint = "Enter Gerekçeler   J Onayı incele   C Kimlikler   Esc Geri"
        elif self.tab == 0:
            c.put(c.height - 3, 0,
                  "P Ping  T Tara  Z Düşük trafik  X Derin  A Ayarlar  L Ağ  Q Çık", DIM)
            hint = "^F Filtre  ^L Temizle  Tab/Oklar  Enter Onayla  F1-F4 Sekme"
            if self.pending_update:
                label = "Y Güncelle"
                x = c.w - width(label)
                if width(hint) + 2 > x:
                    hint = "Tab Seç  Enter Onayla"
                c.put(c.height - 2, x, label, WARN, bold=True)
            # Only effective privileges count. A cached sudo login does not elevate the UI.
            if os.geteuid() == 0:
                source = "sudo" if os.environ.get("SUDO_USER") else "root"
                badge, color = f"● Yönetici yetkisi etkin ({source})", GOOD
            else:
                badge, color = "● Yönetici yetkisi yok · Gerektiğinde sudo önerilir", ERROR
            c.put(c.height - 1, c.w - width(badge), badge, color, bold=True)
        else:
            hint = "Tab Seç   ←→ Biçim   Enter Onayla   Esc Geri"
        c.put(c.height - 2, 0, hint, DIM)

    def draw_scope(self, c):
        split = max(30, c.w // 2 - 3)
        right = split + 3
        c.box(6, 0, split, 9, "KAPSAM")
        c.box(6, right, c.w - right, 9, "İŞLEMLER")
        c.put(7, 2, "IP ve alt ağ", ACCENT, bold=True)
        c.put(8, 2, "IPv4 adresi veya CIDR", DIM)
        c.edit(9, 2, split - 4, self.inputs[0], self.focus == 0, "192.0.2.15 veya IP/24")
        c.put(10, 2, "Alt ağ / maske · otomatik" if self.auto_mask else "Alt ağ  /  maske", DIM)
        c.edit(11, 2, split - 4, self.inputs[1], self.focus == 1, "otomatik")
        filter_label = "Ctrl+F Filtrele" if c.w >= 96 else "^F Filtre"
        clear_label = "Ctrl+L Temizle" if c.w >= 96 else "^L Temizle"
        for i, (x, label) in enumerate([(0, "P Ping başlat"), (15, filter_label),
                                        (0, "L Ağ arayüzü"), (15, clear_label)]):
            c.button(12 + i // 2, x + 2, label, self.focus == i + 2)
        x = right
        c.put(7, x + 2, "Betik işlemleri", ACCENT, bold=True)
        c.put(6, x + 14, " " + self.options.workspace + " ", ACCENT, c.w - x - 16)
        action_width = max(12, (c.w - x - 6) // 2)
        for i, (key, label, _) in enumerate(self.actions()):
            active = self.focus == i + 6
            if i < 8:
                column, row = divmod(i, 4)
                c.put(8 + row, x + 2 + column * action_width,
                      f" {key.upper()}  {label}", ACTIVE if active else PANEL,
                      action_width, active)
            elif key == "c":
                c.put(7, x + 18, " C Kimlikler" if c.w - x < 40 else " C Cihaz kimlikleri",
                      ACTIVE if active else PANEL, c.w - x - 19, active)
            elif key == "z":
                color = ACTIVE if active else ACCENT if self.stealth else PANEL
                c.put(12, x + 2, f" Z {label}", color, c.w - x - 4, active)
            else:
                available = c.w - x - 4
                left = max(16, available // 2)
                offset, size = (0, left) if key == "x" else (left, available - left)
                if key == "y" and size >= 20:
                    label = "Uygulama güncelle"
                c.put(13, x + 2 + offset, f" {key.upper()} {label}", ACTIVE if active else PANEL, size, active)
        try:
            net = self.draft()
        except ValueError as exc:
            c.put(15, 0, str(exc), ERROR)
            return
        if net:
            low, high, count = address_range(net)
            mode = " · Düşük trafik" if self.stealth else ""
            c.put(15, 0, f"  {net}   ·   {count} adres   ·   Motor: {self.options.engine}{mode}",
                  ACCENT, c.w)
            if c.height >= 23:
                matched = sum(d.ip in net for d in self.devices)
                ports = (f"özel ({self.options.ports})" if self.options.port_mode == "custom"
                         else choice_label("port_mode", self.options.port_mode))
                intel = "açık" if self.options.intel else "kapalı"
                c.put(16, 0, f"  Maske {net.netmask}   ·   {matched} eşleşen   ·   "
                           f"port: {ports}   ·   HTTPX: {intel}", DIM, c.w)
        else:
            c.put(15, 0, "  IP girin veya L ile ağ arayüzü seçin. A: Ayarlar", DIM, c.w)
            if c.height >= 23:
                mode = "Düşük Trafik Modu" if self.stealth else "normal"
                c.put(16, 0, f"  Motor: {self.options.engine}   ·   {mode}   ·   "
                           f"A ile tarama ayarlarını düzenleyin", DIM, c.w)

    def draw_table(self, c):
        diff = self.tab == 2
        items = self.changes if diff else self.rows
        title = f"{self.network or 'Tüm kayıtlar'}   ·   "
        if diff and self.reference:
            title += f"{clean(self.reference.name)}  →  {self.source_name}"
        elif diff and self.changes:
            title += "Cihaz geçmişi · " + self.source_name
        elif self.has_data:
            title += self.source_name
        else:
            title += "Bulgular"
        c.put(6, 0, title, ACCENT, bold=True)
        if not self.ping_report and self.has_data:
            current = getattr(self.devices, "port_scope", None)
            label = current.label if current else "Bilinmiyor"
            if diff and self.reference:
                previous = getattr(self.baseline, "port_scope", None)
                before = previous.brief if previous else "Bilinmiyor"
                after = current.brief if current else "Bilinmiyor"
                label = f"{before} → {after}"
                if previous and current and previous.numbers != current.numbers:
                    label += " · Farklı"
            c.put(7, 0, "TCP kapsamı · " + label, DIM)
        header = 8
        current_health = getattr(self.devices, "health", None)
        uncertain = len(getattr(self.rows, "unconfirmed", ()))
        if self.has_data and (diff or current_health or uncertain):
            previous_health = getattr(self.baseline, "health", None) if self.reference else None
            label = current_health.brief if current_health else "Kayıt yok"
            if self.reference:
                label = (previous_health.brief if previous_health else "Kayıt yok") + " → " + label
            alert = any(h and h.inconsistent for h in (previous_health, current_health))
            if uncertain and not diff:
                label += f" · Doğrulanamadı {uncertain} (D)"
            c.put(8, 0, "Ağ sağlığı · " + label, ERROR if alert else DIM)
            header += 1
        if self.has_data:
            changes = []
            summary = provenance.brief(self.devices)
            if diff and self.reference:
                changes = provenance.differences(self.baseline, self.devices)
                summary = provenance.compact(self.baseline) + " → " + provenance.compact(self.devices)
                if changes:
                    summary = f"{len(changes)} fark · " + summary
            c.put(header, 0, "H Tarama · " + summary, WARN if changes else DIM)
            header += 1
        self.page = max(1, c.height - header - 7)
        if not items:
            if not self.has_data:
                action = "Güncel raporu aç"
            elif diff and not self.reference:
                action = "Önceki raporu seç"
            elif diff:
                action = "Cihaz farkı yok · başka rapor seç"
            else:
                action = "Kayıt yok · başka rapor aç"
            c.button(header, 0, action, True)
            c.put(11, 0, "Enter ile dosya seçin. F1 ile IP filtresini düzenleyin.", DIM)
            return
        ping_diff = diff and self.ping_report and reachability.is_report(self.baseline)
        columns = table_columns(items, c.w, diff, self.ping_report, ping_diff)
        c.put(header, 0, " " * c.w, PANEL)
        for _key, title, x, size in columns:
            c.put(header, x, " " + title, PANEL, size, True)
        start = (self.row // self.page) * self.page
        for i in range(start, min(start + self.page, len(items))):
            item = items[i]
            selected = i == self.row
            y = header + 1 + i - start
            if selected:
                c.put(y, 0, " " * c.w, SELECT)
            for key, _title, x, size in columns:
                strong = False
                if key == "ip":
                    value, ink, strong = str(item.ip), SELECT if selected else ACCENT, not selected
                elif key == "status":
                    if diff:
                        value = item.status
                        ink = SELECT if selected else {
                            REVIEW: WARN, POSSIBLE: WARN, MOVED: ACCENT, AMBIGUOUS: WARN, REPLACED: WARN,
                            LEFT: WARN, BACK: GOOD, "Eklendi": GOOD, "Kapsam dışı": DIM, "Değişti": WARN,
                            "Zaman aşımı": WARN, "Doğrulanamadı": WARN}.get(item.status, NORMAL)
                    else:
                        value = item.labels.removeprefix("Ping · ")
                        ink = SELECT if selected else {
                            reachability.REPLIED: GOOD, reachability.SILENT: DIM,
                            reachability.FAILED: ERROR}.get(item.labels, NORMAL)
                elif key == "change":
                    value = _display_change(item, ping_diff)
                    ink = SELECT if selected else NORMAL
                elif key == "vendor":
                    value, ink = _vendor_name(item), SELECT if selected else NORMAL
                elif key == "mac":
                    value, ink = item.mac or "—", SELECT if selected else DIM
                elif key == "ports":
                    value = item.services or "—"
                    ink = SELECT if selected else (PORT if item.ports else DIM)
                else:
                    value = item.labels or "—"
                    ink = SELECT if selected else (LABEL if item.labels else DIM)
                c.put(y, x, " " + value, ink, size, strong)
        c.put(c.height-6, 0, f"{self.row+1} / {len(items)}   ·   PgUp / PgDn", DIM)

    def detail(self):
        if self.tab == 1 and self.rows:
            item = self.rows[self.row]
            if self.ping_report:
                dialogs.details(self.screen, f"Ping   /   {item.ip}", [("Sonuç", reachability.NOTES[item.labels])])
            else:
                host = self.deep_hosts.get(str(item.ip))
                sections = (deep.deep_device_sections(host, item) if host is not None
                            else device_sections(item))
                if getattr(self.rows, "timeline", None) and item.ip in self.rows.timeline.entries:
                    entry = self.rows.timeline.entries[item.ip]
                    sections.append(("CİHAZ GEÇMİŞİ", [("Durum", self.rows.timeline.status(entry)), *entry.details()]))
                if item.identity_source:
                    sections.append(("KİMLİK", [("Kaynak", item.identity_source), ("Kimlik", item.identity_id),
                                                 ("Uyarı", item.identity_reason)]))
                profile = getattr(self.rows, "port_scope", None)
                if getattr(self.rows, "deep_settings", None):
                    sections.append(("DERİN TARAMA", [("Ayarlar", self.rows.deep_settings.label)]))
                if profile:
                    sections.append(("TARAMA KAPSAMI", [("Profil", profile.label),
                                                       ("Seçilen TCP", profile.ports)]))
                dialogs.sections(self.screen, "Cihaz   /   " + str(item.ip), sections)
        elif self.tab == 2 and self.changes:
            item = self.changes[self.row]
            if item.status == REVIEW:
                dialogs.details(self.screen, REVIEW, [("IP", str(item.ip)), ("Neden", item.new.identity_reason),
                                ("İşlem", "J ile yeniden onaylayın." if item.new.identity_id else
                                 "Birden fazla aday var. C ile inceleyin.")])
                return
            if item.status == POSSIBLE:
                hint = item.new.suggestion
                lines = [("Güncel IP", str(item.ip)), *hint.details()]
                if hint.reviewable and self.rows.timeline:
                    lines.append(("J", "Ayrıntılardan çıkıp J ile birleştirmeyi inceleyin."))
                dialogs.details(self.screen, POSSIBLE, lines)
                return
            if item.unavailable:
                message = "Sonuç eksik. Cihaz ve port değişiklikleri karşılaştırılamadı."
                if item.status == "Kapsam dışı":
                    message = "IP rapor kapsamı dışında."
                elif item.missing_record:
                    message = "Bu IP için kayıt yok. Cihazın ağdan çıktığı doğrulanamadı."
                if item.status == LEFT:
                    message = "İki eşik de karşılandı. Ağdan ayrıldığı kesinleşmedi."
                history = item.history.details() if item.history else []
                dialogs.details(self.screen, f"{item.ip}   /   {item.status}", [(item.unavailable, message), *history])
                return
            before = reports.cells(item.old) if item.old else ("",) * len(FIELDS)
            after = reports.cells(item.new) if item.new else ("",) * len(FIELDS)
            lines = item.history.details() if item.history else []
            if item.new and item.new.identity_source:
                lines.insert(0, ("Kimlik kaynağı", item.new.identity_source))
            if item.status == MOVED:
                lines.insert(0, ("IP değişti", _display_change(item, False)))
                lines.insert(1, ("MAC", item.new.mac))
            elif item.status == AMBIGUOUS:
                lines.insert(0, ("Kimlik", "Aynı MAC birden fazla IP’de. Geçmişler birleştirilmedi."))
            lines.extend(("Portlar", f"{reason} · {ports}") for reason, ports in item.port_notes)
            if not item.address_only:
                lines.extend((k, f"{a or '—'}  →  {b or '—'}") for k, a, b in zip(FIELDS, before, after)
                             if a != b and k != "Açık portlar" and not (item.status == MOVED and k == "Adres"))
            if (not item.old or not item.new) and item.status != AMBIGUOUS:
                device = item.old or item.new
                if device.ports:
                    lines.append(("Önce açık" if item.old else "Şimdi açık", device.services))
            lines.extend((port, f"Sürüm  {a or '—'}  →  {b or '—'}")
                         for port, a, b in item.version_changes)
            lines.extend(("İşletim sistemi", f"{a}  →  {b}")
                         for a, b in item.os_changes)
            lines.extend((f"HTTP {port}", f"{a}  →  {b}  ·  {url}")
                         for port, url, a, b in item.http_changes)
            for label, report in (("Önceki kapsam", self.baseline), ("Güncel kapsam", self.devices)):
                if getattr(report, "deep_settings", None):
                    lines.append((label, report.deep_settings.label))
                profile = getattr(report, "port_scope", None)
                if profile:
                    lines.append((label, f"{profile.label} · {profile.ports}"))
            dialogs.details(self.screen, f"{item.ip}   /   {item.status}", lines)
        else:
            self.pick(self.tab == 2 and self.has_data)

    def draw_export(self, c):
        title = ("Ping raporunu kaydet" if self.ping_report else
                 "Derin tarama raporunu kaydet" if self.deep_target or self.deep_hosts or getattr(self.rows, "deep_settings", None) else "Betik raporunu kaydet")
        c.put(6, 0, title, ACCENT, bold=True)
        if not self.has_data:
            c.button(9, 0, "Önce bir rapor aç", True)
            return
        stats = reachability.summary(self.rows) if self.ping_report else f"{len(self.rows)} cihaz    ·    {self.total} açık port"
        c.put(7, 0, f"{self.network or 'Tüm kayıtlar'}    ·    {stats}")
        metrics = getattr(self.rows, "metrics", None)
        if metrics:
            (_, duration), *measurements = metrics.details()
            c.put(8, 0, f"Tüm tarama · {duration}", DIM)
            c.put(10, 0, " · ".join(f"{k} {v}" for k, v in measurements), DIM)
        for i, fmt in enumerate(reports.FORMATS):
            c.button(9, 12*i, ("● " if self.format == i else "○ ") + fmt, self.focus == 0 and self.format == i)
        c.put(11, 0, "Hedef klasör", DIM)
        c.put(12, 0, " " + clean(self.folder), ACTIVE if self.focus == 1 else PANEL, c.w)
        c.button(14, 0, "Kaydet", self.focus == 2)
        if getattr(self.rows, "route", None) and self.options.route_mode != "off":
            note = "Rota bilgisi kaydedilecek." if self.options.route_mode == "report" else "Rota yalnızca ekranda."
        else:
            note = "Her kayıt için yeni dosya oluşturulur."
        health = getattr(self.rows, "health", None)
        if health:
            note = f"Ağ sağlığı · {health.brief} · {note}"
        c.put(15, 0, note, WARN if health and health.inconsistent else DIM)

    def export_key(self, key):
        if not self.has_data:
            if key in ENTER:
                self.pick()
            return
        if key in ("\t", curses.KEY_DOWN, curses.KEY_UP, curses.KEY_BTAB):
            self.focus = (self.focus + (-1 if key in (curses.KEY_UP, curses.KEY_BTAB) else 1)) % 3
        elif key in (curses.KEY_LEFT, curses.KEY_RIGHT, " "):
            self.focus = 0
            self.format = (self.format + (-1 if key == curses.KEY_LEFT else 1)) % 3
        elif key in ENTER:
            if self.focus == 0:
                self.focus = 1
            elif self.focus == 1:
                folder = dialogs.browse(self.screen, self.folder, "Hedef klasörü seç", folders=True)
                if folder:
                    self.folder, self.focus = folder, 2
            else:
                self.busy("Rapor kaydediliyor…")
                fmt = reports.FORMATS[self.format]
                export = self.export_inventory(self.rows)
                if fmt == "CSV":
                    path = integration.export_csv(self.folder, export)
                else:
                    path = reports.save(self.folder, fmt, export, self.network)
                lines = [("Dosya", clean(path)), ("Adres" if self.ping_report else "Cihaz", str(len(self.rows)))]
                if self.notifications:
                    try:
                        integration.notify()
                    except (OSError, ValueError) as exc:
                        lines.append(("Bildirim hatası", clean(exc)))
                dialogs.details(self.screen, "Rapor kaydedildi", lines)
                self.notice("Kaydedildi  ·  " + path.name)

    def scope_key(self, key):
        actions = self.actions()
        if key in ("\t", curses.KEY_DOWN, curses.KEY_BTAB, curses.KEY_UP):
            self.focus = (self.focus + (-1 if key in (curses.KEY_UP, curses.KEY_BTAB) else 1)) % (6 + len(actions))
        elif key == "p":
            self.ping()
        elif key in ENTER:
            if self.focus == 0 and "/" not in self.inputs[0].value:
                if self.auto_mask or self.autofill_mask():
                    self.focus = 2
                else:
                    self.focus = 1
            elif self.focus < 2:
                network = self.draft()
                self.focus = 2 if network else 3
                if network:
                    self.notice(f"{network}  ·  Enter ile ping başlatın veya Tab ile filtreye geçin.")
            elif self.focus < 6:
                (self.ping, self.apply_scope, self.use_local, self.clear_scope)[self.focus - 2]()
            else:
                actions[self.focus - 6][2]()
        elif key in (curses.KEY_LEFT, curses.KEY_RIGHT) and self.focus >= 2:
            shortcut = actions[self.focus - 6][0] if self.focus >= 6 else None
            if shortcut == "x" and key == curses.KEY_RIGHT:
                self.focus += 1
            elif shortcut == "y" and key == curses.KEY_LEFT:
                self.focus -= 1
            else:
                self.focus = 6 if self.focus < 6 else 2
        elif self.focus < 2:
            if not isinstance(key, str) or not key.isprintable() or key in "0123456789./":
                if self.focus == 1 and self.auto_mask and isinstance(key, str) and key in "0123456789./":
                    self.inputs[1] = Editor(limit=15)
                    self.auto_mask = False
                editor = self.inputs[self.focus]
                before = editor.value
                editor.key(key)
                if editor.value == before:
                    return
                if self.focus == 1:
                    self.auto_mask = False
                else:
                    if self.auto_mask:
                        self.inputs[1] = Editor(limit=15)
                        self.auto_mask = False
                    if local.private_network_input(editor.value):
                        self.autofill_mask(typing=True)

    def handle(self, key):
        self.notice("")
        if isinstance(key, str) and key.isascii():
            key = key.lower()
        actions = {shortcut: action for shortcut, _, action in self.actions()}
        if key in ("q", curses.KEY_F10):
            return False
        if key == "\x1b":
            if self.tab == 0:
                return False
            self.switch(0)
        elif key in (curses.KEY_F1, curses.KEY_F2, curses.KEY_F3, curses.KEY_F4):
            self.switch(key - curses.KEY_F1)
        elif key in ("k", "e", "f", "r"):
            self.switch("kefr".index(key))
        elif key == "o":
            self.pick()
        elif key in actions:
            actions[key]()
        elif key == "b":
            self.pick(True)
        elif self.tab == 2 and key == "j":
            self.confirm_identity()
        elif key == "\x06" and self.tab == 0:
            self.apply_scope()
        elif key == "\x0c" and self.tab == 0:
            self.clear_scope()
        elif key == "h":
            self.scan_details()
        elif key == "v":
            self.route_details()
        elif key == "a":
            self.settings()
        elif key == "l":
            self.tab = 0
            self.use_local()
        elif self.tab == 0:
            self.scope_key(key)
        elif self.tab == 3:
            self.export_key(key)
        elif key in ENTER:
            self.detail()
        elif key in ("\t", curses.KEY_RIGHT, curses.KEY_LEFT, curses.KEY_BTAB):
            self.switch(self.tab + (-1 if key in (curses.KEY_LEFT, curses.KEY_BTAB) else 1))
        else:
            self.row = dialogs.move(key, self.row, len(self.rows if self.tab == 1 else self.changes), self.page)
        return True

    def run(self, screen):
        self.screen = screen
        palette()
        if hasattr(curses, "set_escdelay"):
            curses.set_escdelay(60)
        try:
            first = (self.settings_path is not None and not self.update_checked
                     and not self.settings_path.with_name("update-asked").exists())
        except OSError:
            first = False
        while True:
            c = Canvas(screen)
            if c.w < dialogs.MIN_W or c.height < dialogs.MIN_H:
                c.put(0, 0, "Terminali en az 68 × 21 yapın. Q çıkış.", ERROR)
                c.show()
                if screen.get_wch() in ("q", "Q", "\x1b"):
                    return
                continue
            if first:
                first = False
                try:
                    self.upgrade_app(first=True)
                except (ValueError, OSError) as exc:
                    self.notice(exc, True)
                continue
            self.header(c)
            (self.draw_scope, self.draw_table, self.draw_table, self.draw_export)[self.tab](c)
            c.show()
            try:
                if not self.handle(screen.get_wch()):
                    return
            except (OSError, ValueError, RuntimeError) as exc:
                self.notice(exc, True)
