"""Normalize completed HTTPX records without contacting the reported sites."""
from dataclasses import asdict, dataclass
from ipaddress import IPv4Address
import json
import re
from typing import Optional
from urllib.parse import urlsplit

from .model import clean


def _text(value):
    if isinstance(value, list):
        return ", ".join(map(_text, value))
    if isinstance(value, dict):
        return json.dumps(value, ensure_ascii=False)
    return clean(value)


def _cn(tls):
    if isinstance(tls, dict):
        for key in ("subject_cn", "subjectCN", "cn", "common_name", "subject_common_name"):
            if tls.get(key):
                return _text(tls[key])
        tls = tls.get("subject_dn") or tls.get("subjectDN") or tls.get("subject") or tls
    text = _text(tls)
    match = re.search(r"CN=([^,/]+)", text)
    return clean(match[1]) if match else text


@dataclass(frozen=True)
class WebService:
    url: str
    port: int
    status_code: Optional[int] = None
    title: str = ""
    tls: str = ""
    tech: str = ""

    def __post_init__(self):
        if (type(self.port) is not int or not 1 <= self.port <= 65535
                or (self.status_code is not None and
                    (type(self.status_code) is not int or not 100 <= self.status_code <= 599))
                or not all(isinstance(v, str) for v in (self.url, self.title, self.tls, self.tech))):
            raise ValueError("Geçersiz web servisi.")
        for key in ("url", "title", "tls", "tech"):
            object.__setattr__(self, key, clean(getattr(self, key)))

    @classmethod
    def read_many(cls, data):
        if not isinstance(data, list):
            raise ValueError("Web servisleri liste olmalı.")
        try:
            return tuple(cls(**item) for item in data)
        except TypeError:
            raise ValueError("Geçersiz web servisi.") from None

    def record(self):
        return asdict(self)


def failed(row):
    return row.get("failed") is True or bool(row.get("error"))


def status_code(row):
    for field in ("status_code", "status-code", "statusCode"):
        code = clean(row.get(field))
        if re.fullmatch("[1-5][0-9]{2}", code):
            return int(code)
    return None


def _parse(row):
    def pick(*keys):
        return next((row[k] for k in keys if row.get(k) not in ("", None)), "")

    url = clean(pick("url", "input"))
    source = clean(row.get("input")) or url
    parts = urlsplit(source if "://" in source else "//" + source)
    # Keep redirected responses with the original inventory address.
    try:
        ip = IPv4Address(parts.hostname or "")
    except ValueError:
        ip = IPv4Address(clean(pick("ip", "host")) or urlsplit(url).hostname or "")
    port = parts.port or int(row.get("port") or 0)
    if not port:
        port = urlsplit(url).port or (443 if (parts.scheme or urlsplit(url).scheme) == "https" else 80)
    status = status_code(row)
    tls = pick("tls", "tls_grab", "tls-grab", "tls_subject_cn", "subject_cn", "cn", "tls_subject", "subject_dn")
    return str(ip), WebService(url, port, status, _text(row.get("title")), _cn(tls),
                               _text(pick("tech", "technologies", "techs")))


def write_summary(stream, out):
    """One TSV row per IP for Bash, with all endpoint observations in the last field."""
    groups = {}
    for line in stream:
        try:
            row = json.loads(line)
            if not isinstance(row, dict) or failed(row):
                continue
            ip, service = _parse(row)
        except (ValueError, TypeError):
            continue
        groups.setdefault(ip, []).append(service)
    for ip, services in groups.items():
        services.sort(key=lambda s: (s.port, s.url))
        fields = [" · ".join(dict.fromkeys(getattr(s, key) for s in services if getattr(s, key)))
                  for key in ("title", "tls", "tech")]
        payload = json.dumps([s.record() for s in services], ensure_ascii=False, separators=(",", ":"))
        print(ip, *fields, payload, sep="\t", file=out)
