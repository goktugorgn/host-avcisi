"""Live terminal view. Keep requested settings separate from observed activity."""
from collections import defaultdict, deque
import os
import subprocess
import time

from . import reachability, scanner
from .coverage import PortScope
from .deep_progress import DeepProgress, PHASES
from .options import choice_label
from .web_progress import ScanJournal
from .widgets import ACCENT, DIM, GOOD, NORMAL, WARN, Canvas, width

STAGES = ("Cihaz keşfi", "ARP önbelleği", "Port taraması", "Ek bilgiler",
          "Analiz ve etiketleme", "Rapor oluşturma")
TOOLS = {"nmap", "naabu", "rustscan", "httpx", "httpx-toolkit"}


def observed_tools(pid):
    """Only report descendants of this script, including children behind sudo."""
    try:
        rows = subprocess.check_output(
            ["ps", "-ax", "-o", "pid=,ppid=,comm="], stderr=subprocess.DEVNULL,
            timeout=0.2, text=True, errors="replace")
    except (OSError, subprocess.SubprocessError):
        return None
    children = defaultdict(list)
    for line in rows.splitlines():
        fields = line.split(None, 2)
        if len(fields) == 3:
            child, parent, command = fields
            children[parent].append((child, os.path.basename(command)))
    pending, seen, found = [str(pid)], set(), set()
    while pending:
        parent = pending.pop()
        if parent in seen:
            continue
        seen.add(parent)
        for child, name in children[parent]:
            pending.append(child)
            if name in TOOLS:
                found.add(name)
    return ", ".join(sorted(found))


def state(flag):
    return "açık" if flag else "kapalı"


def settings(plan):
    opts = plan.options
    profile = choice_label("port_mode", opts.port_mode)
    if opts.port_mode == "custom":
        profile = PortScope("custom", opts.ports).label
    elif opts.port_mode == "well_known":
        profile += " · 1089 TCP"
    lines = ["Seçilen motor · " + (plan.engine or "auto"), "Portlar · " + profile]
    if plan.deep:
        lines.append(f"NSE · {choice_label('nse_profile', opts.nse_profile)}   OS · {state(opts.os_detect)}")
    else:
        lines.append("ARP ısıtma · " + state("--warm-arp" in plan.args))
        if plan.stealth:
            lines.append("Düşük trafik · Hız sınırları uygulanır")
    lines.append("HTTPX · " + state(opts.intel))
    lines.append("Ortam · " + opts.workspace)
    lines.append(f"Geçmiş · {state(opts.track_history)}   Kimlik önerileri · {state(opts.identity_suggestions)}")
    return lines


class Panel:
    def __init__(self, started, plan=None, verbose=True):
        self.started = self.changed = started
        self.plan = plan
        self.verbose = verbose
        self.details = self.log = verbose
        self.help = False
        self.pid = None
        self.sample_at = started
        self.tools = ""
        self.step = self.done = self.output_size = 0
        self.events = deque(maxlen=20)
        self.analysis = (DeepProgress(plan.progress_dir, plan.target)
                         if plan and plan.deep and plan.progress_dir and verbose else None)
        self.normal = (ScanJournal(plan.progress_dir)
                       if plan and not plan.deep and plan.progress_dir and verbose else None)
        self.selected = settings(plan) if plan else []
        self.event(started, "Başlatıldı")

    @property
    def journal(self):
        return self.analysis or self.normal

    def attach(self, pid):
        self.pid = pid

    def event(self, now, text):
        self.changed = now
        self.events.append(f"{int(now - self.started):>4} sn   {text}")

    def update(self, output, now):
        journal = self.journal
        previous_web = journal.web if journal else None
        if self.analysis:
            phase, count = self.analysis.phase, self.analysis.processed
            discovery = self.analysis.discovery
            active = self.analysis.active
            task = self.analysis.task
            self.analysis.poll(now)
            current = self.analysis.task
            new_device = self.analysis.active != active
            if self.analysis.active and new_device:
                self.event(now, "Aktif cihaz · " + self.analysis.active)
            new_task = current and (new_device or not task or current.name != task.name)
            if phase != self.analysis.phase or new_task or discovery is not self.analysis.discovery:
                self.event(now, self.phase())
            if self.analysis.discovery:
                self.changed = max(self.changed, self.analysis.discovery.changed)
            if count != self.analysis.processed or task != current:
                self.changed = now
        elif journal:
            journal.poll(now)
        if journal:
            if journal.web:
                if journal.web is not previous_web and not self.analysis:
                    self.event(now, self.phase())
                self.changed = max(self.changed, journal.web.changed)
            if journal.web_summary:
                self.event(now, journal.web_summary)
                journal.web_summary = None
        if self.pid and now >= self.sample_at:
            self.sample_at = now + 1
            tools = observed_tools(self.pid)
            if tools != self.tools:
                self.tools = tools
                self.event(now, "Gözlem · " + self.observation())
        if len(output) != self.output_size:
            # Read only new stage markers, including a split marker at the boundary.
            if not self.plan.deep:
                for match in scanner.STEP.finditer(output, max(0, self.output_size - 4)):
                    step = int(match[1])
                    if self.step < step <= len(STAGES):
                        self.step = step
                        self.event(now, f"Aşama {step}/6 · {STAGES[step - 1]}")
            self.output_size = len(output)
            self.changed = now

    def observation(self):
        if self.tools is None:
            return "Süreç bilgisi alınamadı"
        return self.tools or "Motor doğrulanamadı"

    def phase(self):
        if self.journal and self.journal.web:
            return "Aşama · HTTPX web analizi"
        if self.analysis and self.analysis.discovery:
            return "Ön keşif · " + self.analysis.discovery.engine
        if self.analysis and self.analysis.task:
            task = self.analysis.task
            return f"Nmap · {task.percent} · {task.name}"
        if self.analysis and self.analysis.phase:
            return "Aşama · " + PHASES[self.analysis.phase]
        if self.step:
            return f"Aşama {self.step}/6 · {STAGES[self.step - 1]}"
        if self.plan.deep and self.tools:
            if self.tools in ("httpx", "httpx-toolkit"):
                return "Web bilgileri"
            if self.tools in ("naabu", "rustscan"):
                return "Port taraması"
            if self.tools == "nmap":
                return "Nmap aşaması"
        return "Aşama bilgisi bekleniyor"

    def scan(self, screen, output, route):
        now = time.monotonic()
        self.update(output, now)
        live = [("Çalışan · " + self.observation(), GOOD if self.tools else DIM)]
        active = self.analysis and self.analysis.active
        if not active:
            live.append((self.phase(), ACCENT))
        if self.journal and self.journal.web:
            web = self.journal.web
            total, done, replies, timing = web.rows(now, screen.getmaxyx()[1] < 54)
            live.extend([(total, NORMAL), (done, NORMAL), (replies, WARN if web.errors else GOOD),
                         (timing, ACCENT)])
        elif self.analysis:
            height, cols = screen.getmaxyx()
            narrow = cols < 54
            first, second, third = self.analysis.rows(now, narrow)
            warning = self.analysis.timeout or self.analysis.unknown
            live.extend([(first, NORMAL), (second, WARN if warning else DIM), (third, ACCENT)])
            if active:
                if height >= 13:
                    live.append(("Aktif cihaz · " + active, GOOD))
                if self.analysis.task:
                    live.append((self.phase(), ACCENT))
                    live.append((self.analysis.task.timing(narrow), NORMAL))
                else:
                    live.append(("Nmap · Aşama bekleniyor", DIM))
        return self.draw(screen, now, self.plan.label, self.plan.target, route, live)

    def ping(self, screen, network, interface, total, results, route):
        now = time.monotonic()
        self.selected = ["Yöntem · ICMP ping", "Arayüz · " + interface, f"Kapsam · {total} adres"]
        for row in results[self.done:]:
            self.event(now, f"{row.ip} · {row.labels}")
        self.done = len(results)
        live = [(f"Tamamlanan · {self.done}/{total} adres", GOOD),
                (reachability.summary(results), ACCENT)]
        return self.draw(screen, now, "Ping", str(network), route, live, total)

    def draw(self, screen, now, label, target, route, live, total=None):
        c = Canvas(screen)
        elapsed = int(now - self.started)
        age = int(now - self.changed)
        compact = c.height < 17 or c.w < 58
        wide = c.w >= 104 and not compact
        footer = c.height - 1
        title = label if compact else "HOST AVCISI   /   " + label
        timer = f"{elapsed} sn"
        c.put(0, 0, title, ACCENT, max(1, c.w - len(timer) - 1), bold=True)
        c.put(0, max(0, c.w - len(timer)), timer, ACCENT)
        if not compact:
            c.rule(1)
        y = 1 if compact else 2
        if self.analysis and self.analysis.active and c.height < 13:
            target = "Aktif cihaz · " + self.analysis.active
        elif self.analysis and self.analysis.task:
            target += f" · {self.analysis.addresses} hedef adres"
        c.put(y, 0, target, NORMAL, bold=True)
        y += 1
        if not compact and self.plan and self.plan.deep_settings:
            c.put(y, 0, self.plan.deep_settings.label, ACCENT)
            y += 1
        if not compact and route:
            c.put(y, 0, "Rota örneği · " + route.brief, DIM)
            y += 1

        if self.verbose:
            live.append((f"Son değişiklik · {age} sn önce", DIM))
        if not compact and (not self.analysis or wide or c.height >= 24):
            live.append(("Uygulama · " + ("Yönetici" if os.geteuid() == 0 else "Standart kullanıcı"), DIM))
        selected = self.selected if self.details else self.selected[:1]
        if compact and self.plan and self.plan.deep_settings:
            selected = selected[:1] + [self.plan.deep_settings.label] + selected[1:]
        if wide:
            split = c.w // 2
            c.put(y + 1, 0, "CANLI DURUM", ACCENT, bold=True)
            c.put(y + 1, split, "SEÇİLEN AYARLAR", ACCENT, bold=True)
            y += 2
            for i, (value, color) in enumerate(live):
                c.put(y + i, 0, value, color, split - 2)
            for i, value in enumerate(selected):
                c.put(y + i, split, value)
            y += max(len(live), len(selected))
        else:
            available = max(0, footer - y)
            reserve = 2 if self.help or self.log else 0
            minimum = 6 if self.analysis else 3
            web_active = self.journal and self.journal.web
            if web_active or (self.analysis and self.analysis.active and self.analysis.task):
                minimum = 7
            budget = min(available, max(minimum, available - reserve))
            if compact:
                if budget < minimum and (web_active or (self.analysis and self.analysis.active)):
                    engines = f"Seçilen {self.plan.engine} · Çalışan {self.tools or '—'}"
                    rows = [(engines, NORMAL)] + live[1:]
                else:
                    rows = live[:1] + [(selected[0], NORMAL)] + live[1:]
                rows.extend((value, NORMAL) for value in selected[1:])
            else:
                rows = [("CANLI DURUM", ACCENT)] + live
                rows.append(("SEÇİLEN AYARLAR", ACCENT))
                rows.extend((value, NORMAL) for value in selected)
            for value, color in rows[:budget]:
                c.put(y, 0, value, color)
                y += 1
        if total and self.verbose and y < footer:
            filled = c.w * self.done // total
            c.put(y, 0, "█" * filled + "░" * (c.w - filled), ACCENT)
            y += 1
        if self.help and y < footer:
            c.put(y, 0, "D Ayarlar · L Olaylar · H Yardım · Q/Esc İptal", WARN)
            if y + 1 < footer:
                c.put(y + 1, 0, "Çalışan araçlar saniyede bir örneklenir." if self.plan
                      else "İlerleme tamamlanan adres sayısına dayanır.", DIM)
        elif self.log and y + 1 < footer:
            c.put(y, 0, "SON OLAYLAR", ACCENT, bold=True)
            for i, line in enumerate(list(self.events)[-(footer - y - 1):]):
                c.put(y + 1 + i, 0, line, DIM)
        hints = "Esc İptal · D Ayarlar · L Olaylar · H Yardım"
        if width(hints) > c.w:
            hints = "Esc İptal · D/L/H"
        c.put(footer, 0, hints, DIM)
        c.show()
        key = screen.getch()
        if key in (ord("d"), ord("D")):
            self.details = not self.details
        elif key in (ord("l"), ord("L")):
            self.log = not self.log
        elif key in (ord("h"), ord("H")):
            self.help = not self.help
        return key not in (27, ord("q"), ord("Q"), 3)
