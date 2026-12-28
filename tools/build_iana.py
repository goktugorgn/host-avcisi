"""Convert a local IANA registry CSV to an offline index of TCP identifiers."""
import csv
import hashlib
import json
from pathlib import Path
import sys

SOURCE = "https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv"


def build(path):
    names = {}
    states = {}
    other = set()
    with path.open(encoding="utf-8-sig", newline="") as stream:
        for row in csv.DictReader(stream):
            number = row["Port Number"]
            if not number:
                continue
            start, _, end = number.partition("-")
            if int(start) > 1023:
                continue
            for port in range(max(1, int(start)), min(1023, int(end or start)) + 1):
                if row["Transport Protocol"] not in ("tcp", ""):
                    other.add(port)
                    continue
                if row["Service Name"]:
                    names.setdefault(port, []).append(row["Service Name"])
                    continue
                text = row["Description"].lower()
                for prefix, state in (("reserved", "reserved"), ("unassigned", "unassigned"),
                                      ("any private", "private"), ("removed", "withdrawn"),
                                      ("de-registered", "withdrawn")):
                    if text.startswith(prefix):
                        states[port] = state
                        break
                else:
                    raise ValueError(f"Unknown registry status at {port}")
    if names.keys() & states.keys() or names.keys() | states.keys() | other != set(range(1, 1024)):
        raise ValueError("Incomplete or inconsistent TCP registry")
    for port in other - names.keys() - states.keys():
        states[port] = "no_tcp"
    return {"source": SOURCE, "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "tcp": {str(i): names[i] if i in names else states[i] for i in range(1, 1024)}}


if __name__ == "__main__":
    data = build(Path(sys.argv[1]))
    print(json.dumps(data, ensure_ascii=False, indent=2))
