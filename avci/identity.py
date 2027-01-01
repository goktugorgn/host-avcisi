"""One-to-one matching of observed devices, independent of row order."""
from collections import defaultdict
import re

MOVED = "IP değişti"
REPLACED = "Cihaz değişti"
AMBIGUOUS = "Kimlik belirsiz"


def mac_key(value):
    raw = value.strip().lower()
    if re.fullmatch(r"[0-9a-f]{1,2}([:-][0-9a-f]{1,2}){5}", raw):
        raw = "".join(part.zfill(2) for part in re.split("[:-]", raw))
    elif re.fullmatch(r"[0-9a-f]{4}(\.[0-9a-f]{4}){2}", raw):
        raw = raw.replace(".", "")
    if not re.fullmatch("[0-9a-f]{12}", raw) or raw == "000000000000" or int(raw[:2], 16) & 1:
        return ""
    return raw


def by_mac(records):
    index = defaultdict(list)
    for ip, record in records.items():
        key = mac_key(record.mac)
        if key:
            index[key].append(ip)
    return index


def match(before, after):
    """Reserve both ends of unique MAC pairs before any same-IP fallback."""
    old, new = by_mac(before), by_mac(after)
    ambiguous = {key for index in (old, new) for key, ips in index.items() if len(ips) > 1}
    pairs = {new[key][0]: old[key][0] for key in (old.keys() & new.keys()) - ambiguous}
    used = set(pairs.values())
    for ip in before.keys() & after.keys():
        if ip not in used and ip not in pairs:
            pairs[ip] = ip
    return pairs, ambiguous
