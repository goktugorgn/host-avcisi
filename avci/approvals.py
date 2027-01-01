"""Private, workspace-scoped user decisions. Imported reports never grant approval."""
from collections import defaultdict
from contextlib import contextmanager
from dataclasses import replace
from ipaddress import IPv4Address
import json
import os
import sqlite3
import stat
import time
from uuid import uuid4

from .identity import mac_key
from .integrity import Integrity
from .suggestions import names, evidence
from .timeline import Entry, Timeline

APPROVED = "Kullanıcı onaylı"
RECALLED = "Önceki onaydan hatırlandı"
REVIEW = "Yeniden onay gerekli"
SOURCES = ("", APPROVED, RECALLED, REVIEW)


def profile(rows):
    info = Integrity.of(rows)
    deep = rows.deep_settings
    return json.dumps([str(info.target), sorted(rows.port_scope.numbers) if rows.port_scope else [],
                       info.low_traffic, [deep.speed_profile, deep.timeout_limits] if deep else None])


def signature(device):
    host, tls = names(device)
    return dict(host=host, tls=tls, mac=mac_key(device.mac), os=evidence(device)["İşletim sistemi"])


def anchors(sig):
    return {(key, sig[key]) for key in ("host", "tls", "mac") if sig[key]}


def expiry(options, now):
    return None if options.permanent_approvals else now + 86400 * int(options.approval_days)


def snapshot(timeline, ip):
    return json.dumps(replace(timeline, entries={ip: timeline.entries[ip]}, displaced={}).record())


@contextmanager
def database(path):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink():
        raise ValueError("Kimlik dosyası sembolik bağlantı olamaz.")
    fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("Kimlik dosyası tekil bir dosya olmalı.")
        os.fchmod(fd, 0o600)
    finally:
        os.close(fd)
    db = sqlite3.connect(path, timeout=2)
    db.row_factory = sqlite3.Row
    try:
        with db:
            db.execute("""CREATE TABLE IF NOT EXISTS approvals (
                id TEXT PRIMARY KEY, workspace TEXT NOT NULL, profile TEXT NOT NULL,
                approved INTEGER NOT NULL, expires INTEGER, signature TEXT NOT NULL,
                snapshot TEXT NOT NULL, review TEXT NOT NULL DEFAULT '')""")
            db.execute("CREATE INDEX IF NOT EXISTS by_workspace ON approvals(workspace,profile)")
            db.execute("BEGIN IMMEDIATE")
            yield db
    finally:
        db.close()


def records(path, workspace):
    if not path.exists():
        return []
    with database(path) as db:
        return db.execute("SELECT * FROM approvals WHERE workspace=? ORDER BY approved DESC", (workspace,)).fetchall()


def manage(path, options, key, delete=False):
    with database(path) as db:
        args = (options.workspace, key)
        if delete:
            db.execute("DELETE FROM approvals WHERE workspace=? AND id=?", args)
        else:
            now = int(time.time())
            db.execute("UPDATE approvals SET approved=?,expires=? WHERE workspace=? AND id=?",
                       (now, expiry(options, now), *args))


def unpack(row):
    history = Timeline.read(json.loads(row["snapshot"]))
    (ip, entry), = history.entries.items()
    return ip, entry, json.loads(row["signature"])


def save(path, options, rows, device, history, key=None):
    sig = signature(device)
    sig["mac"] = sig["mac"] or history.entries[device.ip].mac
    if not (sig["host"] or sig["tls"]) or Integrity.of(rows).workspace != options.workspace:
        raise ValueError("Ortam ve cihaz adı doğrulanamadı.")
    if any(d.ip != device.ip and anchors(signature(d)) & anchors(sig) for d in rows):
        raise ValueError("Aynı kimlik bilgisi birden fazla cihazda. Onay kaydedilmedi.")
    now = int(time.time())
    scope = profile(rows)
    with database(path) as db:
        existing = db.execute("SELECT * FROM approvals WHERE workspace=? AND profile=?",
                              (options.workspace, scope)).fetchall()
        matches = [r for r in existing if anchors(json.loads(r["signature"])) & anchors(sig)]
        if len(matches) > 1 or (key and (not any(r["id"] == key for r in existing)
                                         or any(r["id"] != key for r in matches))):
            raise ValueError("Birden fazla veya geçersiz kimlik. C ile kayıtları inceleyin.")
        if matches and not key:
            raise ValueError("Bu kimlik zaten kayıtlı. C ile onayı inceleyin.")
        key = key or str(uuid4())
        db.execute("""INSERT INTO approvals VALUES (?,?,?,?,?,?,?,'')
            ON CONFLICT(id) DO UPDATE SET signature=excluded.signature, snapshot=excluded.snapshot,
            approved=excluded.approved, expires=excluded.expires, review=''""",
                   (key, options.workspace, scope, now, expiry(options, now),
                    json.dumps(sig), snapshot(history, device.ip)))
    return key


def linked(history, ip, prior_ip, prior, device):
    """Carry forward the approved snapshot once, including the original manual join."""
    if prior.last >= history.at:
        raise ValueError("Rapor onay kaydından daha yeni değil.")
    entries = dict(history.entries)
    addresses = prior.ip_history or ((prior.first, str(prior_ip)),)
    if prior_ip != ip:
        addresses += ((history.at, str(ip)),)
    for _, address in addresses:
        old_ip = IPv4Address(address)
        old = entries.get(old_ip)
        if old and old.last <= prior.last and old.first >= prior.first:
            del entries[old_ip]
    entries[ip] = replace(prior, seen=prior.seen + 1, last=history.at, misses=0,
                          returned=False, ip_history=addresses, mac=mac_key(device.mac) or prior.mac)
    return replace(history, entries=entries)


def recall(path, options, rows, history):
    """Only called for a new result, never when browsing or replaying files."""
    if not options.recall_approvals or not path.exists() or not rows:
        return history
    if Integrity.of(rows).workspace != options.workspace:
        return history
    now = int(time.time())
    sigs = {d.ip: signature(d) for d in rows}
    index = defaultdict(set)
    for ip, sig in sigs.items():
        for anchor in anchors(sig):
            index[anchor].add(ip)
    live = {d.ip: d for d in rows}
    updates = {}
    isolated = {}
    with database(path) as db:
        saved = db.execute("SELECT * FROM approvals WHERE workspace=? AND profile=?",
                           (options.workspace, profile(rows))).fetchall()
        candidates = defaultdict(list)
        for row in saved:
            prior_ip, prior, sig = unpack(row)
            sig["mac"] = sig["mac"] or prior.mac
            ips = set().union(*(index[k] for k in anchors(sig)))
            if prior_ip in live:
                ips.add(prior_ip)
            for ip in ips:
                candidates[ip].append((row, prior_ip, prior, sig, len(ips)))
        for ip, group in candidates.items():
            row, old_ip, old, sig, count = group[0]
            device, current = live[ip], sigs[ip]
            reason = row["review"]
            expired = row["expires"] is not None and now >= row["expires"]
            if len(group) > 1 or count > 1:
                reason = "Birden fazla kimlik veya adres eşleşiyor."
            elif any(sig[k] and current[k] and sig[k] != current[k] for k in sig):
                labels = {"host": "Hostname", "mac": "MAC", "tls": "TLS", "os": "İşletim sistemi"}
                reason = ", ".join(labels[k] for k in labels if sig[k] and current[k] and sig[k] != current[k]) + " değişti."
            elif not anchors(sig).intersection(anchors(current)):
                reason = "Önceki kimlik bilgileri doğrulanamadı."
            elif old_ip != ip and (not history.complete or any(h["ip"] == str(old_ip) for h in rows.unconfirmed)):
                reason = "Tarama eksik. Eski adres doğrulanamadı."
            elif old.last >= history.at:
                reason = "Rapor sırası doğrulanamadı."
            elif expired and not reason:
                reason = "Onay süresi doldu."
            key = row["id"]
            if reason:
                for record, *_ in group:
                    if reason != "Onay süresi doldu.":
                        db.execute("UPDATE approvals SET review=? WHERE id=?", (reason, record["id"]))
                # The ordinary IP fallback may already have copied the old counters.
                # A pending observation must remain separate from the accepted snapshot.
                isolated[ip] = Entry(history.at, history.at, 1, mac=current["mac"],
                                     ip_history=((history.at, str(ip)),))
                updates[ip] = replace(device, identity_source=REVIEW, identity_reason=reason,
                                      identity_id=key if count == len(group) == 1 else "",
                                      previous_ip=None, suggestion=None)
                continue
            history = linked(history, ip, old_ip, old, device)
            updates[ip] = replace(device, identity_source=RECALLED, identity_id=key, suggestion=None,
                                  previous_ip=old_ip if old_ip != ip else None)
            db.execute("UPDATE approvals SET snapshot=? WHERE id=?", (snapshot(history, ip), key))
    if isolated:
        history = replace(history, entries={**history.entries, **isolated})
    rows[:] = [updates.get(d.ip, d) for d in rows]
    return history


def reapprove(path, options, rows, device):
    """Resolve a single live conflict without trusting a report as authorization."""
    matches = [r for r in records(path, options.workspace)
               if r["id"] == device.identity_id and r["profile"] == profile(rows)]
    if not matches or not rows.timeline or not rows.timeline.complete:
        raise ValueError("Tam rapor ve bu ortamda tek kayıt gerekli.")
    previous_ip, prior, sig = unpack(matches[0])
    if ((previous_ip != device.ip and not anchors(sig).intersection(anchors(signature(device))))
            or (previous_ip != device.ip and any(d.ip == previous_ip for d in rows))
            or prior.last >= rows.timeline.at):
        raise ValueError("Kimlik doğrulanamadı. C ile kayıtları inceleyin.")
    known_mac = sig["mac"] or prior.mac
    if known_mac and mac_key(device.mac) and known_mac != mac_key(device.mac):
        raise ValueError("MAC adresleri farklı. C ile eski kaydı inceleyin.")
    updated = linked(rows.timeline, device.ip, previous_ip, prior, device)
    save(path, options, rows, device, updated, device.identity_id)
    return updated, previous_ip
