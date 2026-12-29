"""Run-wide measurements. Never substitute machine-wide interface counters."""
from dataclasses import asdict, dataclass
from pathlib import Path
import re
from typing import Optional
import time


_SIZE = r"(?:[0-9]{1,3}B|[0-9]{1,12}\.[0-9]{3}[KM]B)"
_COUNTERS = re.compile(
    rf"Raw packets sent: ([0-9]{{1,16}}) \(({_SIZE})\) \| Rcvd: [0-9]{{1,16}} \({_SIZE}\)"
)


def nmap_sent(lines):
    """Sum Nmap's outgoing raw counters. Received packets are not proof of origin."""
    packets = size = 0
    exact = True
    for line in lines:
        match = _COUNTERS.fullmatch(line.strip())
        if not match:
            continue
        count, amount = int(match[1]), match[2]
        if not count or amount == "0B":
            continue
        packets += count
        # Nmap uses decimal units with three digits after the point. MB loses
        # byte precision. In that case keep only the confirmed packet count.
        if amount.endswith("MB"):
            exact = False
        elif amount.endswith("KB"):
            size += int(amount[:-2].replace(".", ""))
        else:
            size += int(amount[:-1])
    if not packets or max(packets, size) >= 2**64:
        return {}
    return dict(nmap_raw_sent_packets=packets, nmap_raw_sent_bytes=size if exact else None)


def clock_ns():
    """Use the same system clock across processes, including on macOS with Python 3.9."""
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC)


@dataclass(frozen=True)
class ScanMetrics:
    duration_ms: int
    traffic_bytes: Optional[int] = None
    ping_payload_sent_bytes: Optional[int] = None
    nmap_raw_sent_packets: Optional[int] = None
    nmap_raw_sent_bytes: Optional[int] = None

    def __post_init__(self):
        for value in (self.duration_ms, self.traffic_bytes, self.ping_payload_sent_bytes,
                      self.nmap_raw_sent_packets, self.nmap_raw_sent_bytes):
            if value is not None and (type(value) is not int or not 0 <= value < 2**64):
                raise ValueError("Geçersiz tarama ölçümü.")
        if self.duration_ms is None:
            raise ValueError("Tarama süresi eksik.")
        if self.nmap_raw_sent_bytes is not None and self.nmap_raw_sent_packets is None:
            raise ValueError("Nmap paket sayısı eksik.")

    @classmethod
    def elapsed(cls, start_ns, **values):
        return cls((clock_ns() - start_ns) // 1_000_000, **values)

    @classmethod
    def from_run(cls, start_ns, stats=None):
        values = {}
        if stats:
            try:
                with Path(stats).open(encoding="ascii", errors="replace") as stream:
                    values = nmap_sent(stream)
            except OSError:
                pass  # Optional counters must never prevent saving a finished scan.
        return cls.elapsed(int(start_ns), **values)

    def record(self):
        return asdict(self)

    @classmethod
    def read(cls, data):
        if data is None:
            return None
        if not isinstance(data, dict):
            raise ValueError("Geçersiz tarama ölçümleri.")
        return cls(data.get("duration_ms"), data.get("traffic_bytes"), data.get("ping_payload_sent_bytes"),
                   data.get("nmap_raw_sent_packets"), data.get("nmap_raw_sent_bytes"))

    def details(self):
        seconds, ms = divmod(self.duration_ms, 1000)
        minutes, seconds = divmod(seconds, 60)
        hours, minutes = divmod(minutes, 60)
        duration = f"{hours:02}:{minutes:02}:{seconds:02},{ms:03}"
        rows = [("Tarama süresi", duration)]
        if self.nmap_raw_sent_packets is not None:
            amount = f"{self.nmap_raw_sent_packets} paket"
            if self.nmap_raw_sent_bytes is not None:
                amount = f"{self.nmap_raw_sent_bytes} bayt · {amount}"
            rows.append(("Nmap ham çıkış", f"{amount} (kısmi)"))
        if self.ping_payload_sent_bytes is not None:
            rows.append(("Ping verisi", f"Gönderilen {self.ping_payload_sent_bytes} bayt (başlıklar hariç)"))
        if self.traffic_bytes is not None:
            rows.append(("Toplam trafik", f"{self.traffic_bytes} bayt"))
        elif len(rows) == 1:
            rows.append(("Toplam trafik", "Ölçülemedi"))
        return rows

    def summary(self):
        return " · ".join(f"{label} {value}" for label, value in self.details())


if __name__ == "__main__":
    print(clock_ns())
