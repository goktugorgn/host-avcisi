"""Presentation-only role estimates from completed reports. Never alter raw labels."""
from collections import Counter
import re

from .model import clean

# (label, service/product tokens, possible TCP associations).
# Ambiguous ports such as 9100 require a service or product indication.
RULES = (
    ("🎫 Kimlik doğrulama", "kerberos kerberos5 kpasswd tacacs", (49, 88, 464)),
    ("🌍 DNS", "dns domain bind named unbound", (53, 853)),
    ("📇 Dizin hizmetleri", "ldap ldaps openldap adws", (389, 636, 3268, 3269, 9389)),
    ("📂 Dosya paylaşımı", "smb samba microsoft-ds nfs ftp afp rsync", (21, 139, 445, 548, 873, 2049)),
    ("🗄️ Veritabanı", "mysql mariadb postgresql mongodb redis mssql ms-sql-s oracle memcached clickhouse",
     (1433, 1521, 3306, 5432, 6379, 11211, 27017)),
    ("🧊 Sanallaştırma", "vmware esxi vcenter proxmox hyper-v", (5480, 8006)),
    ("💾 Depolama ve yedekleme", "iscsi veeam synology qnap truenas minio", (3260, 6161)),
    ("📊 İzleme ve günlükler", "grafana kibana prometheus node-exporter elasticsearch syslog", (601, 5601, 9200)),
    ("🖨️ Yazdırma", "ipp ipps cups printer jetdirect lpd", (515, 631)),
    ("📹 Kamera ve video", "rtsp onvif hikvision dahua", (554,)),
    ("📞 İletişim", "sip sips xmpp asterisk", (5060, 5061, 5222)),
    ("🏭 Endüstriyel iletişim", "modbus mbap opcua", (502,)),
    ("☸️ Konteyner ve orkestrasyon", "kubernetes kubelet docker etcd", (2375, 2376, 2379, 2380, 6443, 10250)),
    ("📧 E-posta", "smtp smtps imap imaps pop3 pop3s postfix dovecot", (25, 110, 143, 465, 587, 993, 995)),
    ("🌐 Web", "http https nginx apache httpd iis", (80, 443, 8080, 8443)),
    ("🖥️ Uzak yönetim", "ssh openssh winrm rdp vnc telnet ms-wbt-server", (22, 23, 3389, 5900, 5985, 5986)),
    ("🔌 Ağ yönetimi", "bgp snmp netconf", (179, 830)),
    ("📨 Mesajlaşma", "amqp rabbitmq kafka mqtt", (1883, 5672, 9092)),
)
BY_TOKEN = {token: label for label, tokens, _ in RULES for token in tokens.split()}
BY_PORT = {number: label for label, _, ports in RULES for number in ports}
UNKNOWN = "❔ Sınıflandırılamadı"


def classify(device):
    """Map possible roles to evidence. A reported service supersedes a port guess."""
    evidence = {}

    def add(label, reason):
        evidence.setdefault(label, set()).add(reason)

    def match(text, source):
        for token in re.findall(r"[a-z0-9]+(?:-[a-z0-9]+)*", text.lower()):
            if token in BY_TOKEN:
                add(BY_TOKEN[token], f"{source} · {token}")

    # HTTPX can identify applications that Nmap only labels as HTTP.
    for service in device.web_services:
        match(service.tech, f"{service.port}/tcp · HTTPX")
    if not any(s.tech for s in device.web_services):
        match(device.tech, "Teknoloji")
    if device.deep_host is None:
        candidates = device.ports
    else:
        candidates = []
        for item in device.deep_host.get("ports", []):
            protocol = clean(item.get("protocol") or "tcp").lower()
            number = item["port"]
            service = clean(item.get("service"))
            product = clean(item.get("product"))
            if product or service.lower() not in ("", "unknown", "tcpwrapped"):
                match(f"{service} {product}", f"{number}/{protocol}")
            elif protocol == "tcp":
                candidates.append(number)
    for port in candidates:
        if port in BY_PORT:
            add(BY_PORT[port], f"{port}/tcp (tahmin)")
    if not evidence:
        return {UNKNOWN: "Yeterli servis bilgisi yok"}
    return {label: ", ".join(sorted(evidence[label])) for label, _, _ in RULES if label in evidence}


def totals(devices):
    counts = Counter()
    for device in devices:
        counts.update(classify(device).keys())
    return counts.most_common()


def detail_rows(device):
    return [("Olası rol", f"{label} · {source}") for label, source in classify(device).items()]
