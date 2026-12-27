"""Terminal interface for the Host Avcısı script and its saved reports."""
import curses

from . import __version__, dialogs, integration, local, reachability, reports
from .model import address_range, clean, compare, scope, select
from .widgets import (ACCENT, ACTIVE, DIM, ENTER, ERROR, HEAD, NORMAL, PANEL, SELECT,
                      Canvas, Editor, palette, width)

TABS = ("Betik", "Bulgular", "Fark", "Çıktı")
FIELDS = ("Adres", "MAC", "Üretici", "Açık portlar", "Güven", "Başlık", "TLS", "Etiketler")
ASCII_LOGO = (
    "░█░█░█▀█░█▀▀░▀█▀░░░░░█▀█░█░█░█▀▀░▀█▀░█▀▀░▀█▀",
    "░█▀█░█░█░▀▀█░░█░░▄▄▄░█▀█░▀▄▀░█░░░░█░░▀▀█░░█░",
    "░▀░▀░▀▀▀░▀▀▀░░▀░░░░░░▀░▀░░▀░░▀▀▀░▀▀▀░▀▀▀░▀▀▀",
)


class App:
    def __init__(self, path=None):
        self.folder = integration.default_folder()
        self.notifications, self.progress = False, True
        self.source, self.reference = None, None
        self.checked = None
        self.devices, self.baseline = [], []
        self.network = None
        self.inputs = [Editor(limit=32), Editor(limit=15)]
        self.tab = self.focus = self.row = self.format = 0
        self.message, self.error = "", False
        if path:
            self.open_file(path)
        else:
            self.refresh()

    @property
    def has_data(self):
        return self.source is not None or self.checked is not None

    @property
    def source_name(self):
        if self.checked:
            return f"Ping · {self.checked}"
        return clean(self.source.name) if self.source else "Betik raporu seçilmedi"

    def ping(self):
        network = self.draft()

        def progress(interface, total, results):
            c = Canvas(self.screen)
            c.put(1, 0, "HOST AVCISI    /    Ping", ACCENT, bold=True)
            c.rule(2)
            c.put(4, 0, f"{network}    ·    {interface}    ·    {total} adres")
            if self.progress:
                filled = max(0, c.w - 2) * len(results) // total
                c.put(6, 0, "█" * filled + "░" * (c.w - 2 - filled), ACCENT)
                c.put(8, 0, f"{len(results)} / {total}    ·    {reachability.summary(results)}")
            c.put(10, 0, "Esc  İptal et ve önceki sonuçlara dön", DIM)
            c.show()
            return self.screen.getch() not in (27, ord("q"), ord("Q"))

        self.screen.timeout(0)
        try:
            devices = reachability.check(network, progress)
        finally:
            self.screen.timeout(-1)
        if devices is None:
            self.notice("Ping iptal edildi. Önceki sonuçlar korundu.")
            return
        self.source, self.checked = None, network
        self.reference, self.baseline = None, []
        self.network, self.devices = network, devices
        self.refresh()
        self.switch(1)
        self.notice(reachability.summary(devices), all(d.labels == reachability.FAILED for d in devices))

    def busy(self, message):
        if self.progress and hasattr(self, "screen"):
            c = Canvas(self.screen)
            c.put(2, 0, "HOST AVCISI   /   host_avcisi.sh", ACCENT)
            c.put(4, 0, message)
            c.show()

    def saved_reports(self, latest=False):
        if self.tab == 0:
            self.apply()
        paths = integration.history()
        if not paths:
            self.notice(f"Betik CSV'si bulunamadı · {integration.default_folder()} · O Dosya aç", True)
            return
        index = 0 if latest else dialogs.choose(self.screen, "Betik raporları   /   Yeniden eskiye",
                                                [clean(p.name) for p in paths])
        if index is not None:
            self.open_file(paths[index])

    def dashboard(self):
        if self.tab == 0:
            self.apply()
        if not self.has_data:
            self.saved_reports(latest=True)
            if not self.has_data:
                return
        if self.ping_report:
            ok, silent, failed = reachability.counts(self.rows)
            dialogs.details(self.screen, "Ping   /   Erişilebilirlik", [
                ("Kaynak", self.source_name), ("Adres", str(len(self.rows))),
                ("Yanıt var", str(ok)), ("Yanıt yok", str(silent)), ("Hata", str(failed)),
                ("Not", "Yanıt alamamak cihazın kapalı olduğunu göstermez. ICMP engellenmiş olabilir.")])
            return
        count, ports, *categories = reports.summary(self.rows)
        values = [("Dosya", self.source_name), ("IP filtresi", str(self.network or "Tüm kayıtlar")),
                  ("Cihaz", str(count)), ("Açık port", str(ports))]
        values.extend((name, str(n)) for name, n in zip(reports.CATEGORIES.values(), categories))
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

    def toggle_notifications(self):
        self.notifications = not self.notifications
        self.notice("Rapor kaydında masaüstü bildirimi " + ("açık" if self.notifications else "kapalı"))

    def toggle_progress(self):
        self.progress = not self.progress
        self.notice("İşlem durumu " + ("gösterilecek" if self.progress else "gizlenecek"))

    def actions(self):
        return [
            ("s", "Son betik raporu", lambda: self.saved_reports(latest=True)),
            ("g", "Rapor geçmişi", self.saved_reports),
            ("d", "Altyapı özeti", self.dashboard),
            ("m", "MAC üreticisi", self.vendor),
            ("u", "OUI güncelle", self.update),
            ("n", "Kayıt bildirimi   " + ("Açık" if self.notifications else "Kapalı"), self.toggle_notifications),
            ("i", "İşlem durumu      " + ("Açık" if self.progress else "Kapalı"), self.toggle_progress),
        ]

    def refresh(self):
        self.rows = select(self.devices, self.network)
        self.ping_report = reachability.is_report(self.devices)
        self.total = sum(len(d.ports) for d in self.rows)
        self.changes = compare(select(self.baseline, self.network), self.rows) if self.reference else []
        self.row = 0

    def open_file(self, path, reference=False):
        self.busy("Rapor okunuyor…")
        devices = reports.load(path)
        if reference:
            self.reference, self.baseline = path, devices
        else:
            self.source, self.devices = path, devices
            self.checked = None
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
            raise ValueError("Bu cihazda kullanılabilir IPv4 adresi yok.")
        index = dialogs.choose(self.screen, "Bu cihaz   /   Yerel adres seç",
                               [f"{name:<14}  {ip}/{mask}" for name, ip, mask in choices])
        if index is not None:
            name, ip, mask = choices[index]
            self.inputs = [Editor(ip, 32), Editor(mask, 15)]
            self.apply()
            self.focus = 2
            self.notice(f"{name} seçildi  ·  {self.network}")

    def apply_scope(self):
        self.apply()
        self.focus = 3
        if not self.has_data:
            self.saved_reports(latest=True)
            return
        self.switch(1)
        self.notice(f"Kapsam  ·  {self.network or 'Tüm kayıtlar'}  ·  {len(self.rows)} kayıt")

    def autofill_mask(self):
        value = self.inputs[0].value.strip()
        if not value or "/" in value or self.inputs[1].value.strip():
            return False
        prefix, source = local.suggest_prefix(value)
        if not prefix:
            return False
        self.inputs[1] = Editor(prefix, 15)
        self.notice(f"Alt ağ /{prefix} otomatik dolduruldu · {source}")
        return True

    def clear_scope(self):
        self.inputs = [Editor(limit=32), Editor(limit=15)]
        self.apply()
        self.focus = 0
        self.notice("IP filtresi kaldırıldı.")

    def header(self, c):
        for row, logo in enumerate(ASCII_LOGO):
            c.put(row, 0, logo, HEAD, min(width(logo), c.w), True)
        version = f"v{__version__}  ·  UTF-8"
        if width(ASCII_LOGO[0]) + 1 + width(version) > c.w:
            version = f"v{__version__}"
        c.put(0, c.w - width(version), version, HEAD)
        c.put(3, 0, "HOST AVCISI", ACCENT, bold=True)
        c.put(3, 16, "local network console", DIM)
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
            hint = "↑↓ Seç  Enter Detay  D Özet  M MAC  B Önceki  R Çıktı  Esc Geri"
        elif self.tab == 0:
            hint = "P Ping başlat   L Cihaz   Tab Seç   Enter Onayla   Q Çık"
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
        c.put(10, 2, "Alt ağ  /  maske", DIM)
        c.edit(11, 2, split - 4, self.inputs[1], self.focus == 1, "otomatik")
        for i, (x, label) in enumerate([(0, "P Ping başlat"), (16, "Filtrele"), (0, "L Bu cihaz"), (16, "Temizle")]):
            c.button(12 + i // 2, x + 2, label, self.focus == i + 2)
        x = right
        c.put(7, x + 2, "Betik işlemleri", ACCENT, bold=True)
        action_width = max(12, (c.w - x - 6) // 2)
        for i, (key, label, _) in enumerate(self.actions()):
            active = self.focus == i + 6
            column, row = divmod(i, 4)
            c.put(8 + row, x + 2 + column * action_width,
                  f" {key.upper()}  {label}", ACTIVE if active else PANEL,
                  action_width, active)
        try:
            net = self.draft()
        except ValueError as exc:
            c.put(15, 0, str(exc), ERROR)
            return
        if net:
            low, high, count = address_range(net)
            c.put(15, 0, f"  {net}   ·   {low} – {high}   ·   {count} adres", ACCENT, c.w)
            if c.height >= 23:
                matched = sum(d.ip in net for d in self.devices)
                c.put(16, 0, f"  Maske {net.netmask}   ·   {matched} eşleşen kayıt", DIM, c.w)
        else:
            c.put(15, 0, "  IP girin veya L ile adres seçin. O ile rapor açın.", DIM, c.w)

    def draw_table(self, c):
        diff = self.tab == 2
        items = self.changes if diff else self.rows
        title = f"{self.network or 'Tüm kayıtlar'}   ·   "
        if diff and self.reference:
            title += f"{clean(self.reference.name)}  →  {self.source_name}"
        elif self.has_data:
            title += self.source_name
        else:
            title += "Bulgular"
        c.put(6, 0, title, ACCENT, bold=True)
        if not items:
            if not self.has_data:
                action = "Güncel raporu aç"
            elif diff and not self.reference:
                action = "Önceki raporu seç"
            elif diff:
                action = "Fark yok · başka rapor seç"
            else:
                action = "Kayıt yok · başka rapor aç"
            c.button(9, 0, action, True)
            c.put(11, 0, "Enter ile dosya seçin. F1 ile IP filtresini düzenleyin.", DIM)
            return
        c.put(8, 0, " IP adresi", PANEL, c.w)
        ping_diff = diff and self.ping_report and reachability.is_report(self.baseline)
        c.put(8, 18, "Durum" if diff else "Ping sonucu" if self.ping_report else "Üretici / Ad", PANEL)
        if diff or not self.ping_report:
            c.put(8, 38, "Önce → Şimdi" if diff else "MAC", PANEL)
            if not diff:
                c.put(8, 56, "Açık portlar", PANEL)
        if not diff and not self.ping_report and c.w >= 96:
            c.put(8, 76, "Etiketler", PANEL)
        start = (self.row // self.page) * self.page
        for i in range(start, min(start + self.page, len(items))):
            item = items[i]
            color = SELECT if i == self.row else NORMAL
            y = 9 + i - start
            c.put(y, 0, " " + str(item.ip), color, c.w)
            if diff:
                def display(device):
                    if not device:
                        return ""
                    return device.labels.removeprefix("Ping · ") if ping_diff else device.services
                c.put(y, 18, item.status, color, 19)
                c.put(y, 38, f"{display(item.old) or '—'} → {display(item.new) or '—'}", color)
            elif self.ping_report:
                ink = color if i == self.row else {reachability.REPLIED: ACCENT, reachability.SILENT: DIM,
                                                   reachability.FAILED: ERROR}[item.labels]
                c.put(y, 18, item.labels.removeprefix("Ping · "), ink)
            else:
                c.put(y, 18, item.vendor or item.name or "—", color, 19)
                c.put(y, 38, item.mac or "—", color, 17)
                c.put(y, 56, item.services or "—", color, c.w - 56)
                if c.w >= 96:
                    c.put(y, 76, item.labels or "—", color, c.w - 76)
        c.put(c.height-6, 0, f"{self.row+1} / {len(items)}   ·   PgUp / PgDn", DIM)

    def detail(self):
        if self.tab == 1 and self.rows:
            item = self.rows[self.row]
            if self.ping_report:
                notes = {reachability.REPLIED: "ICMP yanıtı alındı.",
                         reachability.SILENT: "Yanıt alınmadı. Cihaz kapalı veya ICMP engellenmiş olabilir.",
                         reachability.FAILED: "Ping tamamlanamadı. Sistem izinlerini ve bağlantıyı kontrol edin."}
                dialogs.details(self.screen, f"Ping   /   {item.ip}", [("Sonuç", notes[item.labels])])
            else:
                dialogs.details(self.screen, "Cihaz   /   " + str(item.ip), list(zip(FIELDS, reports.cells(item))))
        elif self.tab == 2 and self.changes:
            item = self.changes[self.row]
            before = reports.cells(item.old) if item.old else ("",) * len(FIELDS)
            after = reports.cells(item.new) if item.new else ("",) * len(FIELDS)
            lines = [(k, f"{a or '—'}  →  {b or '—'}") for k, a, b in zip(FIELDS, before, after) if a != b]
            dialogs.details(self.screen, f"{item.ip}   /   {item.status}", lines)
        else:
            self.pick(self.tab == 2 and self.has_data)

    def draw_export(self, c):
        c.put(6, 0, "Ping raporunu kaydet" if self.ping_report else "Betik raporunu kaydet", ACCENT, bold=True)
        if not self.has_data:
            c.button(9, 0, "Önce bir rapor aç", True)
            return
        stats = reachability.summary(self.rows) if self.ping_report else f"{len(self.rows)} cihaz    ·    {self.total} açık port"
        c.put(7, 0, f"{self.network or 'Tüm kayıtlar'}    ·    {stats}")
        for i, fmt in enumerate(reports.FORMATS):
            c.button(9, 12*i, ("● " if self.format == i else "○ ") + fmt, self.focus == 0 and self.format == i)
        c.put(11, 0, "Hedef klasör", DIM)
        c.put(12, 0, " " + clean(self.folder), ACTIVE if self.focus == 1 else PANEL, c.w)
        c.button(14, 0, "Kaydet", self.focus == 2)
        c.put(15, 0, "Her kayıt için yeni dosya oluşturulur.", DIM)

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
                if fmt == "CSV":
                    path = integration.export_csv(self.folder, self.rows)
                else:
                    path = reports.save(self.folder, fmt, self.rows, self.network)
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
                if self.autofill_mask():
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
            self.focus = 6 if self.focus < 6 else 2
        elif self.focus < 2:
            if not isinstance(key, str) or not key.isprintable() or key in "0123456789./":
                self.inputs[self.focus].key(key)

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
        while True:
            c = Canvas(screen)
            if c.w < dialogs.MIN_W or c.height < dialogs.MIN_H:
                c.put(0, 0, "Terminali en az 68 × 21 yapın. Q çıkış.", ERROR)
                c.show()
                if screen.get_wch() in ("q", "Q", "\x1b"):
                    return
                continue
            self.page = c.height - 15
            self.header(c)
            (self.draw_scope, self.draw_table, self.draw_table, self.draw_export)[self.tab](c)
            c.show()
            try:
                if not self.handle(screen.get_wch()):
                    return
            except (OSError, ValueError, RuntimeError) as exc:
                self.notice(exc, True)
