"""Read only this session's local progress journal and completed XML records."""
from dataclasses import dataclass
from datetime import datetime
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
import re
import xml.etree.ElementTree as ET

from .discovery_progress import DiscoveryProgress
from .model import clean

PHASES = {"discovery": "Ön keşif", "queue": "Cihaz analizi", "batch": "Toplu analiz",
          "analyzed": "Analiz sonrası", "web": "Web bilgileri", "report": "Rapor hazırlığı"}


@dataclass(frozen=True)
class NmapTask:
    """Last timing sample for one Nmap task, independent of device counts."""
    name: str
    percent: str = "—"
    remaining: str = "—"
    finish: str = "—"

    @classmethod
    def sample(cls, name, element):
        percent, remaining, finish = "—", "—", "—"
        raw = element.get("percent", "")
        if re.fullmatch(r"[0-9]{1,3}(?:[.][0-9]{1,6})?", raw) and float(raw) <= 100:
            percent = "%" + raw.replace(".", ",")
        raw = element.get("remaining", "")
        if re.fullmatch(r"[0-9]{1,9}", raw):
            minutes, seconds = divmod(int(raw), 60)
            hours, minutes = divmod(minutes, 60)
            remaining = (f"{hours}:" if hours else "") + f"{minutes:02}:{seconds:02}"
        raw = element.get("etc", "")
        if re.fullmatch(r"[0-9]{1,11}", raw) and int(raw):
            try:
                finish = datetime.fromtimestamp(int(raw)).strftime("%H:%M:%S")
            except (ValueError, OverflowError, OSError):
                pass
        return cls(name, percent, remaining, finish)

    def timing(self, narrow):
        if narrow:
            return f"ETA {self.remaining} · Bitiş {self.finish}"
        return f"Kalan süre {self.remaining} · Aşama bitişi {self.finish}"


def outcome(host):
    if host.get("timedout", "").lower() in ("true", "1", "yes"):
        return "timeout"
    status = host.find("status")
    if (status is None or status.get("state") in (None, "up")) and any(
            a.get("addrtype") == "ipv4" and a.get("addr") for a in host.findall("address")):
        return "complete"
    return "unknown"


class DeepProgress:
    def __init__(self, folder, target):
        self.folder = Path(folder)
        self.journal = None
        self.offset = 0
        self.phase = ""
        self.discovery = None
        self.addresses = IPv4Network(target, strict=False).num_addresses
        self.total = None
        self.complete = self.timeout = self.unknown = 0
        self.watch_xml()
        self.queue = None
        self.started = self.latest = 0

    @property
    def processed(self):
        return self.complete + self.timeout + self.unknown

    def record(self, result, now):
        if result == "timeout":
            self.timeout += 1
        elif result == "complete":
            self.complete += 1
        else:
            self.unknown += 1
        self.latest = now

    def watch_xml(self, path=None, active=None):
        self.xml = path
        self.active = active
        self.task = None
        self.xml_offset = 0
        self.parser = ET.XMLPullParser(events=("end",)) if path else None

    def read_xml(self, now):
        # The final XML tag need not exist yet. Only closed host records count.
        with self.xml.open("rb") as stream:
            stream.seek(self.xml_offset)
            chunk = stream.read(512 * 1024)
            self.xml_offset = stream.tell()
        if not chunk:
            return
        self.parser.feed(chunk)
        for _, element in self.parser.read_events():
            if element.tag in ("taskbegin", "taskprogress", "taskend"):
                name = clean(element.get("task"))[:80]
                if name and (self.phase == "batch" or self.active):
                    if element.tag == "taskbegin":
                        self.task = NmapTask(name)
                    elif element.tag == "taskprogress":
                        self.task = NmapTask.sample(name, element)
                    elif self.task and self.task.name == name:
                        self.task = None
                element.clear()
            elif element.tag == "host" and not self.active:
                # Queued devices are counted only on the final result/failed event.
                result = outcome(element)
                if result != "unknown" or self.addresses == 1:
                    self.record(result, now)
                element.clear()
            elif element.tag == "nmaprun":
                if not self.active and self.addresses == 1 and not self.processed:
                    self.record("unknown", now)
                self.task = None
                self.xml = None

    def consume(self, line, now):
        kind, _, value = line.partition(" ")
        root = self.journal.parent
        if kind == "queue" and re.fullmatch(r"deep\.[a-zA-Z0-9]+", value):
            self.queue = root / value
            with (self.queue / "hosts.tsv").open("rb") as hosts:
                self.total = sum(1 for row in hosts if row.strip())
            self.started = now
        elif kind == "batch" and re.fullmatch(r"sh_deep\.[a-zA-Z0-9]+", value):
            self.watch_xml(root / value)
            self.total = 1 if self.addresses == 1 else None
        elif kind == "active" and self.phase == "queue" and self.processed < self.total:
            try:
                address = str(IPv4Address(value[:-4])) if value.endswith(".xml") else None
            except ValueError:
                address = None
            self.watch_xml(self.queue / value if address else None, address)
            return
        elif kind in ("result", "failed") and self.phase == "queue" and self.processed < self.total:
            self.watch_xml()
            result = "unknown"
            if kind == "result" and re.fullmatch(r"[0-9.]+\.xml", value):
                try:
                    host = ET.parse(self.queue / value).find("host")
                    if host is not None:
                        result = outcome(host)
                except (ET.ParseError, OSError, LookupError):
                    pass
            self.record(result, now)
            return
        elif kind not in ("discovery", "web", "analyzed", "report"):
            return
        self.discovery = None
        if kind == "discovery":
            engine, _, directory = value.partition(" ")
            if engine in ("rustscan", "naabu") and re.fullmatch(r"deep\.[a-zA-Z0-9]+", directory):
                self.discovery = DiscoveryProgress(engine, root / directory, now)
        if self.active:
            self.watch_xml()
        self.task = None
        self.phase = kind

    def poll(self, now):
        try:
            if self.journal is None:
                self.journal = next(self.folder.glob("host-avcisi.*/panel.events"), None)
                if self.journal is None:
                    return
            with self.journal.open("rb") as stream:
                stream.seek(self.offset)
                for _ in range(64):
                    raw = stream.readline()
                    if not raw.endswith(b"\n"):
                        break
                    self.offset = stream.tell()
                    self.consume(raw.decode("ascii", "replace").strip(), now)
            if self.discovery:
                self.discovery.poll(now)
            elif self.xml:
                self.read_xml(now)
        except (ET.ParseError, LookupError):
            # Stop displaying an invalid stream, but keep listening for its final result.
            self.task = self.xml = None
        except (OSError, ValueError):
            # Cleanup may race the last redraw. Monitoring must not abort a scan.
            return

    def rows(self, now, narrow=False):
        if self.discovery:
            return self.discovery.rows(now, narrow)
        remaining = None if self.total is None else max(0, self.total - self.processed)
        total = "?" if self.total is None else self.total
        left = "?" if remaining is None else remaining
        counts = f"Toplam {total} · Tamamlanan {self.complete} · Kalan {left}"
        issues = f"Zaman aşımı {self.timeout} · Belirsiz {self.unknown}"
        if narrow:
            counts = f"Top {total} · Biten {self.complete} · Kalan {left}"
            issues = f"Zaman aşımı {self.timeout} · ? {self.unknown}"
        if self.phase == "queue" and self.total:
            ratio = self.processed / self.total
            filled = int(12 * ratio)
            bar = "█" * filled + "░" * (12 - filled)
            eta = "hesaplanıyor"
            if not remaining:
                eta = "00:00"
            elif self.processed >= 3 and self.latest - self.started >= 1:
                average = (self.latest - self.started) / self.processed
                seconds = round(average * remaining - (now - self.latest))
                eta = f"~{seconds // 60:02}:{seconds % 60:02}" if seconds > 0 else "yenileniyor"
            prefix = "" if narrow else bar + " "
            timing = f"{prefix}%{int(100 * ratio)} · Analiz ETA {eta}"
        elif self.task:
            timing = self.task.timing(narrow)
        else:
            timing = f"{self.addresses} hedef adres · ETA —"
        return counts, issues, timing
