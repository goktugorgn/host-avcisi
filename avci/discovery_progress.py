"""Read-only, per-session display data for the deep scan's first stage."""
from collections import deque
from http.client import HTTPConnection, HTTPException
from ipaddress import IPv4Address
import json
import re
from threading import Thread


_ANNOUNCEMENT = re.compile(
    rb"Metrics available at http://(localhost|127\.0\.0\.1|\[::1\]):([0-9]{1,5})/metrics(?:\s|$)"
)
_HOST_PORT = re.compile(rb"(?:Open\s+)?([0-9.]{7,15}):([0-9]{1,5})")


def local_endpoint(folder):
    """Never assume the default port belongs to this run or follow arbitrary URLs."""
    with (folder / "naabu.log").open("rb") as log:
        match = _ANNOUNCEMENT.search(log.read(65536))
    if match and 1024 <= int(match[2]) <= 65535:
        return ("::1" if match[1] == b"[::1]" else "127.0.0.1", int(match[2]))
    return None


def counters(endpoint):
    # A direct loopback connection bypasses proxy settings and follows no redirects.
    connection = HTTPConnection(*endpoint, timeout=0.3)
    try:
        connection.request("GET", "/metrics")
        response = connection.getresponse()
        if response.status != 200:
            return None
        data = json.loads(response.read(16384))
        if not isinstance(data, dict):
            return None
        packets, total = data.get("packets"), data.get("total")
        if type(packets) is int and type(total) is int and 0 <= packets <= total and 0 < total < 2**64:
            return packets, total
    except (HTTPException, OSError, ValueError, RecursionError):
        pass
    finally:
        connection.close()
    return None


class DiscoveryProgress:
    def __init__(self, engine, folder, now):
        self.engine = engine
        self.folder = folder
        self.started = self.changed = self.next_poll = now
        self.offset = 0
        self.hosts = set()
        self.pairs = set()
        self.samples = deque(maxlen=10)
        self.worker = self.reading = None

    def read_rustscan(self, now):
        # Count only complete, distinct records. Output volume is not scan coverage.
        with (self.folder / "ports.txt").open("rb") as stream:
            stream.seek(self.offset)
            chunk = stream.read(65536)
        end = chunk.rfind(b"\n") + 1
        self.offset += end
        for line in chunk[:end].splitlines():
            match = _HOST_PORT.fullmatch(line.strip())
            if not match or not 1 <= int(match[2]) <= 65535:
                continue
            try:
                host = int(IPv4Address(match[1].decode("ascii")))
            except ValueError:
                continue
            pair = (host << 16) | int(match[2])
            if pair not in self.pairs:
                self.hosts.add(host)
                self.pairs.add(pair)
                self.changed = now

    def sample(self, now, reading):
        if reading is None:
            self.samples.clear()
            return
        packets, total = reading
        if self.samples:
            _, previous, budget = self.samples[-1]
            if total != budget or packets < previous:
                self.samples.clear()
        if not self.samples or packets != self.samples[-1][1]:
            self.changed = now
        self.samples.append((now, packets, total))

    def request(self, endpoint):
        self.reading = counters(endpoint)

    def poll(self, now):
        if self.worker and not self.worker.is_alive():
            self.sample(now, self.reading)
            self.worker = None
        if now < self.next_poll or self.worker:
            return
        if self.engine == "rustscan":
            self.next_poll = now + 0.25
            self.read_rustscan(now)
        else:
            self.next_poll = now + 1
            endpoint = local_endpoint(self.folder)
            if endpoint:
                self.reading = None
                self.worker = Thread(target=self.request, args=(endpoint,), daemon=True)
                self.worker.start()

    def rows(self, now, narrow):
        elapsed = int(now - self.started)
        clock = f"Ön keşif süresi · {elapsed} sn"
        if self.engine == "rustscan":
            return (clock, f"Açık portlu cihaz · {len(self.hosts)}",
                    f"IP–port çifti · {len(self.pairs)}")
        if not self.samples or now - self.samples[-1][0] > 3:
            return clock, "Naabu · Metrik bekleniyor", "İlerleme — · ETA —"
        started, first, _ = self.samples[0]
        latest, packets, total = self.samples[-1]
        # Truncate so the last unprocessed packet cannot display as 100%.
        percent = f"%{packets * 1000 // total / 10:.1f}".replace(".", ",")
        eta = "—"
        if packets == total:
            eta = "00:00"
        elif latest - started >= 1 and packets > first and latest - self.changed < 3:
            seconds = max(1, round((total - packets) * (latest - started) / (packets - first)))
            eta = f"~{seconds // 60:02}:{seconds % 60:02}"
        filled = 12 * packets // total
        bar = "" if narrow else "█" * filled + "░" * (12 - filled) + " "
        return clock, f"Paket · {packets}/{total}", f"{bar}{percent} · ETA {eta}"
