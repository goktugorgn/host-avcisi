"""Per-run HTTPX telemetry. A dispatched URL can still be waiting for a result."""
import json
from pathlib import Path
import re

from .web import failed, status_code

_FILES = re.compile(r"web (sh_(?:deep_)?urls\.[a-zA-Z0-9]+) (sh_(?:deep_)?httpxjson\.[a-zA-Z0-9]+)")
_HOSTS = re.compile(rb"\bHosts:\s*(\d{1,12})\s*/\s*(\d{1,12})\b")


def key(url):
    # The script supplies root URLs only. Keep scheme and non-default port distinct.
    if not isinstance(url, str):
        return ""
    url = url.strip().rstrip("/")
    if url.startswith("http://") and url.endswith(":80"):
        return url[:-3]
    if url.startswith("https://") and url.endswith(":443"):
        return url[:-4]
    return url


class WebProgress:
    def __init__(self, root, urls, output, now):
        with (root / urls).open(encoding="utf-8") as stream:
            self.targets = {key(line) for line in stream if line.strip()}
        self.total = len(self.targets)
        self.output = root / output
        self.stats = root / "httpx.stats"
        self.offset = self.stats_offset = 0
        self.started = self.changed = self.latest = now
        self.dispatched = None
        self.responses = set()
        self.errors = set()

    @property
    def completed(self):
        return len(self.responses) + len(self.errors)

    def record(self, row):
        if not isinstance(row, dict):
            return
        url = key(row.get("input") or row.get("url"))
        if url not in self.targets or url in self.responses:
            return
        if failed(row):
            self.errors.add(url)
        elif status_code(row) is not None:
            self.errors.discard(url)
            self.responses.add(url)

    def poll(self, now, final=False):
        before = self.completed, len(self.responses), self.dispatched
        if self.stats.exists():
            with self.stats.open("rb") as stream:
                stream.seek(self.stats_offset)
                for line in stream:
                    if not line.endswith(b"\n") and not final:
                        break
                    self.stats_offset = stream.tell()
                    match = _HOSTS.search(line)
                    if match and int(match[2]) == self.total:
                        hosts = int(match[1])
                        if hosts <= self.total and (self.dispatched is None or hosts > self.dispatched):
                            self.dispatched = hosts
        with self.output.open("rb") as stream:
            start = self.offset
            stream.seek(start)
            for line in stream:
                if not line.endswith(b"\n") and not final:
                    break
                self.offset = stream.tell()
                try:
                    self.record(json.loads(line))
                except (ValueError, RecursionError):
                    continue
                if not final and self.offset - start > 512 * 1024:
                    break
        if self.completed != before[0]:
            self.latest = now
        if before != (self.completed, len(self.responses), self.dispatched):
            self.changed = now

    def rows(self, now, narrow):
        done = self.completed
        left = self.total - done
        # The last dispatch sample may be older than the latest JSON records.
        if done == self.total:
            admitted = str(done)
        elif self.dispatched is not None and self.dispatched >= done:
            admitted = str(self.dispatched)
        else:
            admitted = f"≥{done}" if done else "—"
        percent = f"%{done * 1000 // self.total / 10:.1f}".replace(".", ",") if self.total else "—"
        eta = "—"
        duration = self.latest - self.started
        if done and not left:
            eta = "00:00"
        elif done >= 2 and duration >= 1:
            seconds = round(duration * left / done - (now - self.latest))
            if seconds > 0:
                eta = f"~{seconds // 60:02}:{seconds % 60:02}"
        if narrow:
            return (f"URL {self.total} · Alınan {admitted}",
                    f"Biten {done} · Kalan {left}",
                    f"Yanıt {len(self.responses)} · Hata {len(self.errors)}",
                    f"{percent} · ETA {eta}")
        return (f"Toplam URL {self.total} · İşleme alınan {admitted}",
                f"Tamamlanan {done} · Kalan {left}",
                f"Yanıt alınan {len(self.responses)} · Hata {len(self.errors)}",
                f"{percent} · HTTPX ETA {eta}")


class ScanJournal:
    """Tail the private event file shared by normal and deep scan panels."""
    def __init__(self, folder):
        self.folder = Path(folder)
        self.journal = None
        self.offset = 0
        self.web = self.web_summary = None

    def consume(self, line, now):
        match = _FILES.fullmatch(line)
        if match:
            self.web = WebProgress(self.journal.parent, *match.groups(), now)
        elif line.startswith("web_done ") and self.web:
            web, self.web = self.web, None
            try:
                web.poll(now, final=True)
            except OSError:
                pass
            self.web_summary = (f"HTTPX · {web.completed}/{web.total} URL · "
                                f"{len(web.responses)} yanıt · {len(web.errors)} hata")
            if line != "web_done 0":
                self.web_summary += " · Kesildi"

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
            if self.web:
                self.web.poll(now)
        except (OSError, ValueError):
            # Stage files may disappear during cleanup.
            return
