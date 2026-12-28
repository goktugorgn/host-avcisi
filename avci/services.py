"""Offline display hints for completed reports. Never used to choose scan targets."""
from collections import Counter
import json
from pathlib import Path

# Standard associations and common product defaults. See README for sources.
# Port numbers alone do not identify a product. Keep UDP conventions explicit.
TCP_HINTS = {
    1: ("🔀", "TCPMUX", "TCP servis çoklayıcısı"),
    7: ("🔁", "Echo", "Gelen veriyi geri gönderir"),
    9: ("🗑️", "Discard", "Gelen veriyi atar"),
    13: ("🕒", "Daytime", "Tarih ve saat bilgisi"),
    19: ("🔤", "Chargen", "Karakter üretimi"),
    20: ("📁", "FTP Data", "Dosya aktarımı veri kanalı"),
    37: ("🕒", "Time", "Ağ üzerinden zaman bilgisi"),
    43: ("📇", "WHOIS", "Kayıt bilgisi sorguları"),
    49: ("🔑", "TACACS", "Ağ erişimi için kimlik doğrulama"),
    67: ("📡", "BOOTP sunucu", "DHCP normalde UDP kullanır"),
    68: ("📡", "BOOTP istemci", "DHCP normalde UDP kullanır"),
    102: ("🔗", "ISO-TSAP", "TCP üzerinden ISO taşıma servisi"),
    104: ("🏥", "DICOM", "Tıbbi görüntü aktarımı"),
    137: ("📇", "NetBIOS NS", "Ad kaydı ve çözümleme"),
    138: ("📡", "NetBIOS Datagram", "Genellikle UDP kullanır"),
    194: ("💬", "IRC", "Sohbet ağı"),
    502: ("🏭", "Modbus TCP", "Endüstriyel veri iletişimi"),
    514: ("🖥️", "Remote Shell", "Klasik Syslog çoğunlukla UDP kullanır"),
    515: ("🖨️", "LPD", "Ağ yazdırma kuyruğu"),
    563: ("📰", "NNTPS", "Şifreli haber grubu erişimi"),
    593: ("🪟", "RPC over HTTP", "HTTP üzerinden RPC"),
    601: ("📋", "Syslog", "Bağlantı tabanlı günlük aktarımı"),
    647: ("🔄", "DHCP Failover", "DHCP sunucuları arası eşitleme"),
    830: ("⚙️", "NETCONF SSH", "Ağ cihazı yapılandırma yönetimi"),
    989: ("📁", "FTPS Data", "Şifreli dosya aktarımı veri kanalı"),
    990: ("🔒", "FTPS", "Şifreli dosya aktarımı kontrol kanalı"),
    21: ("📁", "FTP", "Dosya aktarımı"),
    22: ("🔐", "SSH", "Uzak kabuk ve dosya aktarımı"),
    23: ("📟", "Telnet", "Uzak terminal"),
    25: ("📧", "SMTP", "Sunucular arası e-posta"),
    53: ("🌍", "DNS", "Ad çözümleme ve bölge aktarımı"),
    69: ("📁", "TCP belirsiz", "TFTP genellikle UDP kullanır"),
    80: ("🌐", "HTTP", "Web erişimi"),
    88: ("🎫", "Kerberos", "Kimlik doğrulama ve bilet dağıtımı"),
    110: ("📥", "POP3", "E-posta alma"),
    111: ("🔗", "rpcbind", "RPC servis dizini"),
    119: ("📰", "NNTP", "Haber grupları"),
    123: ("🕒", "TCP belirsiz", "NTP genellikle UDP kullanır"),
    135: ("🪟", "MSRPC", "Windows RPC uç nokta eşleyicisi"),
    139: ("📁", "NetBIOS", "Oturum ve dosya paylaşımı"),
    143: ("📥", "IMAP", "Posta kutusu eşitleme"),
    161: ("📡", "SNMP", "Cihaz izleme, genellikle UDP"),
    162: ("🔔", "SNMP Trap", "Cihaz bildirimleri, genellikle UDP"),
    179: ("🛣️", "BGP", "Ağlar arası yönlendirme"),
    389: ("📇", "LDAP", "Dizin sorguları"),
    427: ("🔎", "SLP", "Yerel servis dizini"),
    443: ("🔒", "HTTPS", "TLS üzerinden web erişimi"),
    445: ("📂", "SMB", "Dosya ve yazıcı paylaşımı"),
    464: ("🎫", "Kerberos kpasswd", "Parola değiştirme"),
    465: ("📤", "SMTP TLS", "Şifreli posta gönderimi"),
    548: ("🍎", "AFP", "Apple dosya paylaşımı"),
    554: ("🎥", "RTSP", "Medya akışı denetimi"),
    587: ("📤", "SMTP Submission", "İstemciden posta gönderimi"),
    623: ("🔧", "ASF / BMC", "Donanım yönetimi, IPMI çoğunlukla UDP"),
    631: ("🖨️", "IPP", "Ağ üzerinden yazdırma"),
    636: ("🔐", "LDAPS", "TLS üzerinden dizin sorguları"),
    853: ("🌍", "DNS over TLS", "Şifreli ad çözümleme"),
    873: ("🔄", "rsync", "Dosya eşitleme"),
    902: ("🧊", "VMware ESXi", "Sanallaştırma trafiği"),
    903: ("🧊", "VMware ESXi", "Eski uzak konsol bağlantıları"),
    993: ("📥", "IMAPS", "Şifreli posta eşitleme"),
    995: ("📥", "POP3S", "Şifreli posta alma"),
    1080: ("🔀", "SOCKS", "Vekil sunucu"),
    1194: ("🔐", "OpenVPN", "Sanal özel ağ"),
    1433: ("🗄️", "MSSQL", "Microsoft SQL Server"),
    1521: ("🗄️", "Oracle", "Veritabanı dinleyicisi"),
    1723: ("🔐", "PPTP", "VPN kontrol bağlantısı"),
    1883: ("📡", "MQTT", "IoT mesajlaşması"),
    2049: ("📂", "NFS", "Ağ dosya sistemi"),
    2181: ("🔗", "ZooKeeper", "Dağıtık sistem koordinasyonu"),
    2375: ("🐳", "Docker (HTTP)", "Konteyner yönetimi"),
    2376: ("🐳", "Docker (TLS)", "Şifreli konteyner yönetimi"),
    2379: ("🗄️", "etcd", "İstemci bağlantıları"),
    2380: ("🔗", "etcd", "Küme üyeleri arası iletişim"),
    3000: ("📊", "Grafana / HTTP", "Gösterge paneli veya web uygulaması"),
    3128: ("🔀", "Squid / HTTP proxy", "Web vekil sunucusu"),
    3260: ("💾", "iSCSI", "Ağ üzerinden blok depolama"),
    3268: ("📇", "AD Global Catalog", "Orman genelinde dizin sorguları"),
    3269: ("🔐", "AD Global Catalog TLS", "Şifreli genel katalog"),
    3306: ("🗄️", "MySQL / MariaDB", "İlişkisel veritabanı"),
    3389: ("🖥️", "RDP", "Uzak masaüstü"),
    3478: ("📞", "STUN / TURN", "Gerçek zamanlı iletişim"),
    4369: ("🔗", "Erlang EPMD", "Erlang düğüm dizini"),
    4443: ("🔒", "HTTPS", "Alternatif web erişimi"),
    4505: ("⚙️", "Salt", "Olay yayını"),
    4506: ("⚙️", "Salt", "İstek ve yanıtlar"),
    4789: ("🔀", "TCP belirsiz", "VXLAN UDP kullanır"),
    5000: ("🌐", "HTTP / AirPlay", "Uygulama veya medya servisi"),
    5001: ("🔒", "HTTPS / AirPlay", "Uygulama veya medya servisi"),
    5060: ("📞", "SIP", "IP telefonu sinyalleşmesi"),
    5061: ("📞", "SIP TLS", "Şifreli sinyalleşme"),
    5222: ("💬", "XMPP", "Anlık mesajlaşma"),
    5353: ("🌍", "TCP belirsiz", "mDNS UDP kullanır"),
    5432: ("🗄️", "PostgreSQL", "İlişkisel veritabanı"),
    5480: ("🧊", "vCenter Web", "Cihaz yönetim arayüzü"),
    5601: ("📊", "Kibana", "Arama ve görselleştirme"),
    5672: ("📨", "AMQP", "Mesaj kuyruğu"),
    5683: ("📡", "CoAP", "IoT cihaz iletişimi"),
    5900: ("🖥️", "VNC", "Uzak ekran"),
    5985: ("🪟", "WinRM (HTTP)", "Windows uzaktan yönetim"),
    5986: ("🪟", "WinRM (HTTPS)", "Şifreli Windows yönetimi"),
    6161: ("💾", "Veeam", "Yedekleme bileşeni"),
    6379: ("🗄️", "Redis", "Bellek içi veri deposu"),
    6443: ("☸️", "Kubernetes API", "Küme yönetimi"),
    6881: ("🔄", "BitTorrent", "Eşler arası dosya aktarımı"),
    7547: ("📡", "TR-069", "Abone cihazı yönetimi"),
    8000: ("🌐", "HTTP", "Alternatif web servisi"),
    8006: ("🧊", "Proxmox Web", "Sanallaştırma yönetimi"),
    8080: ("🌐", "HTTP", "Alternatif web servisi"),
    8081: ("🌐", "HTTP", "Alternatif web servisi"),
    8088: ("🌐", "HTTP / YARN", "Web uygulaması veya kaynak yönetimi"),
    8123: ("🏠", "Home Assistant / ClickHouse", "Otomasyon veya HTTP arayüzü"),
    8443: ("🔒", "HTTPS", "Alternatif TLS web servisi"),
    8888: ("🌐", "HTTP", "Alternatif web servisi"),
    9000: ("📦", "MinIO / PHP-FPM", "Nesne depolama veya uygulama servisi"),
    9090: ("📈", "Prometheus / Cockpit", "İzleme veya sistem yönetimi"),
    9092: ("📨", "Kafka", "Olay akışı"),
    9100: ("🖨️", "Printer / JetDirect / Node Exporter", "Yazdırma veya metrikler"),
    9200: ("🔎", "Elasticsearch", "Arama API'si"),
    9300: ("🔗", "Elasticsearch", "Küme iletişimi"),
    9389: ("📇", "AD Web Services", "Active Directory yönetimi"),
    9418: ("📦", "Git", "Depo aktarımı"),
    9443: ("🔒", "HTTPS", "Alternatif TLS web servisi"),
    10000: ("⚙️", "Webmin / HTTP", "Sistem yönetimi veya web uygulaması"),
    10250: ("☸️", "Kubelet", "Kubernetes düğüm yönetimi"),
    11211: ("🗄️", "Memcached", "Dağıtık önbellek"),
    15672: ("📨", "RabbitMQ Management", "Mesaj kuyruğu yönetimi"),
    17988: ("🛠️", "HPE iLO", "Uzak ortam bağlantısı"),
    17990: ("🛠️", "HPE iLO", "Uzak konsol"),
    27017: ("🗄️", "MongoDB", "Belge veritabanı"),
    32400: ("🎬", "Plex", "Medya sunucusu"),
}

REGISTRY_STATES = {
    "unassigned": ("⚪", "Atanmamış", "IANA servis ataması yok"),
    "reserved": ("🚧", "Ayrılmış", "IANA tarafından ayrılmış port"),
    "private": ("🏢", "Özel kullanım", "Servis adı belirtilmemiş"),
    "withdrawn": ("🗃️", "Kayıt kaldırılmış", "Güncel servis ataması yok"),
    "no_tcp": ("❔", "TCP kaydı yok", "Yalnızca başka protokolde kayıt var"),
}


def _load_registry():
    data = json.loads(Path(__file__).with_name("iana_tcp.json").read_text(encoding="utf-8"))
    for key, entry in data["tcp"].items():
        port = int(key)
        if port in TCP_HINTS:
            continue
        if isinstance(entry, list):
            note = "IANA TCP servis adı" if len(entry) == 1 else "Birden fazla IANA servis adı"
            TCP_HINTS[port] = ("📘", " / ".join(entry), note)
        else:
            TCP_HINTS[port] = REGISTRY_STATES[entry]


_load_registry()


def hint(port):
    entry = TCP_HINTS.get(port)
    if not entry:
        return "❔ Bilinmeyen servis"
    icon, name, description = entry
    return f"{icon} {name} · {description}"


def popular_ports(devices):
    """Count each reported TCP port once per device in the visible inventory."""
    counts = Counter()
    for device in devices:
        if device.deep_host is None:
            counts.update(set(device.ports))
        else:
            counts.update({p["port"] for p in device.deep_host["ports"]
                           if (p.get("protocol") or "tcp").lower() == "tcp"})
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:100]
