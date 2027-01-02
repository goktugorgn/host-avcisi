"""Standalone, expandable inventory reports. All device data is rendered as text."""
from html import escape
from pathlib import Path

from . import deep, details, provenance, reachability
from .integrity import Integrity
from .timeline import previous_addresses
from .services import hint, popular_ports
from .roles import classify, totals as role_totals

INVENTORY = ("IP adresi / Ad", "Üretici / MAC", "Açık portlar", "Etiketler", "Teknolojiler")
PING = ("IP adresi", "Ping sonucu")


def _summary(device, ping):
    if ping:
        return [escape(str(device.ip)), escape(device.labels.removeprefix("Ping · "))]

    def pair(primary, secondary):
        return escape(primary or "—") + (f"<small>{escape(secondary)}</small>" if secondary else "")

    ports = "".join(f"<b>{port}</b>" for port in device.ports[:6])
    if len(device.ports) > 6:
        ports += f"<b>+{len(device.ports) - 6}</b>"
    return [
        pair(str(device.ip), device.name),
        pair(device.vendor, device.mac),
        ports or "—",
        pair(device.labels, "Olası · " + " · ".join(classify(device))),
        escape(device.tech or "—"),
    ]


def _sections(device, ping):
    if ping:
        return [("PING", [("Sonuç", reachability.NOTES[device.labels])])]
    if device.deep_host is not None:
        return deep.deep_device_sections(device.deep_host, device, full_scripts=True)
    return details.device_sections(device)


def _role_summary(out, devices):
    out.write('<section class="roles"><h2>🏷️ Olası cihaz rolleri</h2>'
              '<p class="hint">Bir cihaz birden fazla rolde sayılabilir. '
              'Dayanakları görmek için cihaz satırını açın.</p><ul>')
    for label, count in role_totals(devices):
        out.write(f'<li>{escape(label)} <b>{count} cihaz</b></li>')
    out.write('</ul></section>')


def _port_summary(out, devices):
    rows = popular_ports(devices)
    if not rows:
        return
    out.write('<section class="frequency"><h2>📊 En sık görülen TCP portları</h2>'
              '<p class="hint">Bu raporda en çok cihazda görülen 100 porta kadar gösterilir. '
              'Servis adları port numarasına dayalı tahminlerdir.</p>'
              '<div tabindex="0" role="region" aria-label="Port sıklığı"><table>'
              '<thead><tr><th>Port</th><th>Olası servis</th><th>Cihaz</th></tr></thead><tbody>')
    for port, count in rows:
        out.write(f'<tr><td>{port}</td><td>{escape(hint(port))}</td>'
                  f'<td>{count} / {len(devices)}</td></tr>')
    out.write('</tbody></table></div></section>')


def write_html(out, devices, network, services):
    ping = reachability.is_report(devices)
    title = "Ping sonuçları" if ping else "Ağ envanteri"
    columns = PING if ping else INVENTORY
    stats = reachability.summary(devices) if ping else f"{len(devices)} cihaz · {services} açık port"
    css = Path(__file__).with_name("report.css").read_text(encoding="utf-8")
    out.write(f"""<!doctype html>
<html lang="tr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Host Avcısı · {title}</title><style>{css}</style></head>
<body><main class="{'ping' if ping else 'inventory'}">
<header><strong><svg viewBox="0 0 32 32" aria-hidden="true">
<circle cx="16" cy="16" r="13"/><circle cx="16" cy="16" r="7"/>
<path d="M16 16L26 6"/><circle cx="10" cy="20" r="2" fill="currentColor"/>
</svg>Host Avcısı</strong><span>{escape(network)}</span></header>
<div class="intro"><h1>{title}</h1><p>{stats}</p></div>""")
    metrics = getattr(devices, "metrics", None)
    if metrics:
        out.write(f'<p class="hint">Tüm tarama · {escape(metrics.summary())}</p>')
    out.write("<section class='scan-info'><h2>Tarama kimliği ve ayarları</h2><dl>")
    for key, value in provenance.details(devices):
        out.write(f"<div><dt>{escape(key)}</dt><dd>{escape(value)}</dd></div>")
    out.write("</dl></section>")
    health = getattr(devices, "health", None)
    if health:
        out.write("<section><h2>Ağ sağlığı</h2><dl>")
        for key, value in health.details():
            out.write(f"<div><dt>{escape(key)}</dt><dd>{escape(value)}</dd></div>")
        out.write("</dl></section>")
    route = getattr(devices, "route", None)
    if route:
        out.write("<section><h2>Tarama başlangıcında ağ ve rota</h2><dl>")
        for key, value in route.details():
            out.write(f"<div><dt>{escape(key)}</dt><dd>{escape(value)}</dd></div>")
        out.write("</dl></section>")
    if getattr(devices, "deep_settings", None):
        out.write(f'<p class="hint">{escape(devices.deep_settings.label)}</p>')
    profile = getattr(devices, "port_scope", None)
    if profile:
        out.write(f'<p class="hint">Port profili · {escape(profile.label)}</p>'
                  f'<p style="overflow-wrap:anywhere">Seçilen TCP portları · {escape(profile.ports)}</p>')
    elif not ping:
        out.write('<p class="hint">TCP kapsamı bilinmiyor.</p>')
    if not ping:
        out.write("<section><h2>Tarama bütünlüğü</h2><dl>")
        for key, value in Integrity.of(devices).details(devices):
            out.write(f"<div><dt>{escape(key)}</dt><dd>{escape(value)}</dd></div>")
        out.write("</dl></section>")
    identities = [d for d in devices if d.identity_source]
    if identities:
        out.write("<section><h2>Kimlik eşleştirmeleri</h2><dl>")
        for device in identities:
            explanation = " · ".join(filter(None, (device.identity_source, device.identity_reason, device.identity_id)))
            out.write(f"<div><dt>{device.ip}</dt><dd>{escape(explanation)}</dd></div>")
        out.write("</dl></section>")
    hints = [d for d in devices if d.suggestion]
    if hints:
        out.write("<section><h2>Olası IP değişiklikleri · Geçmişler ayrı</h2><dl>")
        for device in hints:
            content = " · ".join(f"{label} {value}" for label, value in device.suggestion.details())
            out.write(f"<div><dt>{device.ip}</dt><dd>{escape(content)}</dd></div>")
        out.write("</dl></section>")
    moves = previous_addresses(devices)
    if moves:
        out.write("<section><h2>IP değişiklikleri</h2><dl>")
        for device in devices:
            if device.ip in moves:
                out.write(f"<div><dt>{escape(device.mac)}</dt><dd>{moves[device.ip]} → {device.ip}</dd></div>")
        out.write("</dl></section>")
    timeline = getattr(devices, "timeline", None)
    if timeline and timeline.entries:
        out.write(f"<section><h2>Cihaz geçmişi</h2><p>Eşik · {timeline.minimum} tarama ve {timeline.hours} saat</p><dl>")
        for ip, entry in sorted(timeline.entries.items()):
            summary = " · ".join(f"{key} {value}" for key, value in entry.details())
            out.write(f"<div><dt>{ip} · {escape(timeline.status(entry))}</dt><dd>{escape(summary)}</dd></div>")
        out.write("</dl></section>")
    if devices and not ping:
        _role_summary(out, devices)
        _port_summary(out, devices)
    if getattr(devices, "unconfirmed", ()):
        out.write("<section><h2>Doğrulanamayan adresler · Cihaz sayısına dahil değil</h2><dl>")
        for ip, state in deep.unconfirmed_rows(devices):
            out.write(f"<div><dt>{escape(ip)}</dt><dd>{escape(state)}</dd></div>")
        out.write("</dl></section>")
    if not devices:
        out.write("<p>Bu kapsamda cihaz kaydı yok.</p>")
    else:
        out.write('<p class="hint">Ayrıntıları görmek için bir satır seçin.</p>')
        out.write('<div class="list"><div class="row headings" aria-hidden="true">')
        for label in columns:
            out.write(f"<span>{label}</span>")
        out.write("</div>")
        for device in devices:
            out.write('<details><summary class="row">')
            for label, value in zip(columns, _summary(device, ping)):
                out.write(f'<span><span class="caption">{label}</span>{value}</span>')
            out.write('</summary><div class="panel">')
            for heading, rows in _sections(device, ping):
                out.write(f"<section><h2>{escape(heading)}</h2><dl>")
                for key, value in rows:
                    out.write(f"<div><dt>{escape(key)}</dt><dd>{escape(value)}</dd></div>")
                out.write("</dl></section>")
            out.write("</div></details>")
        out.write("</div>")
    out.write("</main></body></html>")
