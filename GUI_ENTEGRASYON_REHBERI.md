# Host Avcısı GUI entegrasyon rehberi

Bu belge, `host_avcisi.sh` içindeki özelliklerin terminal arayüzündeki güncel durumunu açıklar. Arayüze bağlanmayan betik özellikleri betikten kaldırılmadı; betik CLI olarak çalışmaya devam eder.

## Mevcut GUI akışı

`hostavcisi` veya `./host_avcisi.sh --ui` şu işlemleri sunar:

- IP ve CIDR girişi
- Ağ arayüzü adreslerini seçme (`L`); “Bu cihaz” yerine “Ağ arayüzü” adlandırması kullanılır
- Standart ping kontrolü; ping sonucunu durdurma ve önceki sonucu koruma
- `T` ile ağ taraması: betiğin keşif, port, HTTP/TLS ve raporlama akışını çalıştırır. `A` panelinde seçilen motor ve parametreler kullanılır; sonuç `--save` ile CSV'ye yazılır, yazılan yol stdout'tan doğrulanır ve rapor **Bulgular** sekmesinde açılır.
- `A` ile tarama ayarları: motor (`auto`/`naabu`/`rustscan`/`nmap`), **port modu** (`default` 38 / `top100` 100 / `well_known` 1089 / `custom`), ARP ısıtma, HTTPX istihbaratı ve motora göre Naabu hız/timeout/retry, RustScan süre/ulimit/batch/sıra, Nmap zamanlama/min-hız, HTTPX timeout/thread/hız limiti/yönlendirme alanları düzenlenir. Port girişi yalnızca `custom` modda görünür. Değerler `avci/options.py` içinde doğrulanır; motor/port modu değişince bölümler dinamik güncellenir.
- `Z` ile Düşük Trafik Modu açma/kapatma. Açıkken `T` ağ taraması `--stealth --warm-arp` ile çalışır. Düşük Trafik Modu yalnızca betik taramasını etkiler; ping ve derin taramayı değiştirmez. Profil: ARP-only keşif (decoy/parçalama yok, ek ping yok), Naabu hız ≤150 / retry ≤1 / thread 1 / root SYN, RustScan `--host-port --scan-order random --tries 1` ve batch ≤256 (Nmap/script yok), Nmap T2 + `--scan-delay 1s --max-retries 1 --randomize-hosts -Pn` ve root iken `-sS -f --data-length 24 --source-port 53`, HTTPX thread ≤2 / timeout ≥5 / rate ≤5 / retry 0 / random-agent / yönlendirme kapalı. `A` panelindeki agresif değerler düşük trafik modunda tavanlanır.
- `X` ile derin tarama: **Betik** sekmesindeki IP/CIDR hedefi (`--deep <ip|cidr> --deep-json`) veya **Bulgular/Fark** sekmesindeki seçili kayıt için çalıştırılır. CIDR verildiğinde alt ağdaki tüm adresler taranır. Derin tarama `A` panelindeki motoru izler: `rustscan`/`naabu` önce açık portları bulur, Nmap yalnızca bu portlarda servis/sürüm ve betik çalıştırır; `nmap` seçiliyse doğrudan Nmap; `auto` Naabu → RustScan → Nmap zinciri. Seçilen port modu/listesi (`--port-mode`/`--ports`, `-p "$PORTS"`) ve `http-title,http-headers,http-server-header,ssl-cert,banner,ssh-hostkey` betikleri kullanılır. Betik Nmap XML'ini `avci/deep.py` ile yapılandırılmış JSON'a çevirir (motor destekli taramada XML'ler `deep-merge` ile birleştirilir); arayüz bunu normal tarama gibi **Bulgular** tablosuna yükler ve merkezi rapor klasörüne `reports.save(..., script=True)` ile CSV yazar (geçmişte görünür). Detay ekranında servis/sürüm, web başlığı, TLS CN, teknolojiler ve betik çıktıları görünür; `F4` ile ayrıca dışa aktarılabilir. `NSOCK ERROR` uyarıları filtrelenir; servisi olmayan cihazlara sahte etiket yazılmaz.
- `T` ve `X` sırasında ilerleme/geçen süre, `Esc` ile iptal ve hata bildirimi; iptal veya hata önceki sonuçları korur
- `G` ve `S` varsayılan klasördeki otomatik CSV raporlarını kullanır. `F4` ile dışa aktarılan CSV ve JSON dosyaları `O` ile açılır.
- IP filtresi
- Bulgular ve bölümlü cihaz detayı: **Enter** ile CİHAZ (IP/ad/MAC/üretici/güven), ETİKETLER, AÇIK PORTLAR / SERVİSLER (port, yaygın servis adı, web adresi) ve WEB & TLS (web adresleri, başlık, TLS sertifikası, teknolojiler) bölümleri açılır; `avci/details.py` bilinen alanları, hostname bağlamını ve emoji etiketlerini bu yapıya dönüştürür. Normal tarama etiketleri betikten emojiyle gelir; `label_from_intel` artık hostname’i de alır, `bridge.decode_rows` emojiyi silmez; derin tarama etiketleri `details.port_labels(ports, hostname)` ile aynı emoji kategorilerini kullanır.
- Bulgular tablosu genişliğe göre sütun genişliklerini içeriğe uyarlar; uzun port/etiketler taşmaz, dar ekranda Etiketler ve MAC sütunları sırayla gizlenir. Renkler sabit xterm-256 değerleridir: üst menü/başlıklar camgöbeği, etiketler kırmızı, portlar yeşil, IP adresleri camgöbeği, seçim camgöbeği zemin üzerinde siyahtır; mavi/mor metin vurgusu yoktur.
- İki raporu karşılaştırma
- CSV, JSON ve HTML dışa aktarma. HTML raporu cihaz satırlarını açıp kapatmak için yerleşik `details` ve `summary` öğelerini kullanır.
- MAC/OUI üretici sorgusu
- ARP'si çözülemeyen `(incomplete)` / `<incomplete>` kayıtları MAC/üretici placeholder'ı olarak gösterilmez; yalnızca bu placeholder'lardan oluşan boş satırlar rapor yüklenirken filtrelenir. Port, başlık veya başka cihaz bilgisi olan satırlar korunur.
- OUI veritabanını güncelleme
- Rapor bildirimi ve işlem durumu ayarı
- Ana menü klavye işlemleri: `P` ping, `T` ağ tara, `Z` düşük trafik modu, `X` derin tara, `L` ağ arayüzü, `Ctrl+F` filtreyi uygula, `Ctrl+L` filtreyi temizle; sağ karttaki `S/G/D/M/U/N/I` işlemleri ve `F1-F4` sekmeleri de kısayollarla çalışır.

## Dosya yönetimi

- `avci/coverage.py` içindeki `Inventory.port_scope` raporun özgün TCP profilini ve port listesini tutar. Bash, çözümlenmiş listeyi rapor köprüsüne ayrı argümanlarla iletir. CSV'de `PORT_MODE` ve `TCP_SCOPE` sütunları kullanılır. JSON'da `tcp_scope` rapor düzeyindedir. Profil bilgisi eksikse arayüz güncel ayarlardan kapsam tahmin etmez.
- Bash, her çalıştırmada `TMPDIR` altında benzersiz bir dizin oluşturur. `TMPDIR` boşsa `/tmp` kullanılır. Çıkışta yalnızca o çalışmanın dizini silinir.
- `avci/preferences.py`, `A` panelindeki ayarları doğrular ve kullanıcıya özel `host-avcisi/settings.json` dosyasını atomik olarak değiştirir. Varsayılan kök `~/.config` dizinidir. Mutlak `XDG_CONFIG_HOME` değeri önceliklidir.
- Derin cihaz kayıtları `Device.deep_host` alanında taşınır. CSV dışa aktarımı ayrıntı varsa `DEEP_JSON` sütununu ekler. JSON karşılığı `deep_host` alanıdır. Dokuz alanlı Bash aktarımı değişmedi. İki derin kaydın karşılaştırması cihaz özetine ek olarak ortak port ve protokollerin servis sürümlerini kapsar. Ham betik çıktıları karşılaştırmaya katılmaz.
- Otomatik kayıtta hata oluşursa cihazlar ekranda kalır. Kullanıcı `F4` ile tekrar kaydedebilir.

### Web yanıtları ve port durumları

| Veri | CSV | JSON | Görünüm |
| --- | --- | --- | --- |
| HTTPX yanıtları | `HTTP_STATUS` özeti ve `WEB_JSON` listesi | Cihazın `web_services` listesi | Cihaz ayrıntıları ve HTML |
| Nmap’in tekil ve toplu port durumları | `DEEP_JSON` içinde `other_ports` ve `extra_ports` | `deep_host` içinde aynı alanlar | Cihaz ayrıntıları ve HTML |
| Doğrulanamayan hedefler | İlk veri satırında `NMAP_UNCONFIRMED_JSON` | Rapor düzeyinde `unconfirmed_hosts` | Altyapı özeti ve HTML |

`avci/web.py` HTTPX yanıtlarını IP’ye göre gruplar. `avci/bridge.py` geleneksel dokuz özet alanına ek olarak geçici dosyadan servis listesini okur. Her `Device.web_services` kaydı URL, port, durum kodu, başlık, sertifika adı ve teknoloji bilgilerini taşır. Eksik HTTP durum kodu JSON’da `null`, ekranda `—` olur. Eski raporlarda bulunmayan servis listesi boş kabul edilir.

`Inventory.unconfirmed` kayıtları IP filtresine uyar ve cihaz sayısına eklenmez. Filtre sonucunda yalnızca bu adresler kaldığında CSV, rapor bilgilerini tek satırda korur. Toplu Nmap sonuçları tek tek portlara dağıtılmaz.

## Python tarafındaki uygulama

- `avci/services.py`, yerel açıklamaları ve `iana_tcp.json` içindeki servis adlarını birleştirir. `avci/roles.py` cihaz başına olası rolleri ve dayanaklarını hesaplar. Ham etiketler ve karşılaştırma alanları korunur. CSV'de `POSSIBLE_ROLES` sütunu varsa kapsam sütunlarından önce gelir. JSON'da `possible_roles` her cihazın içindedir.

- `avci/html_report.py` cihaz ayrıntılarını terminalle aynı bölüm işlevlerinden alır. Derin raporun betik çıktıları HTML’de 180 karakterle sınırlanmaz. `avci/report.css` dosyası dışa aktarım sırasında HTML içine gömülür.

- `avci/scanner.py`: hedef, komut argümanları ve `--deep` sudo parolasını tutan `Plan`; çocuk süreç sonucu için `Result`. Betik `/bin/bash` ile argüman dizisi üzerinden, kabuk yorumu olmadan başlatılır.
- `avci/options.py` ayarları doğrular. `SHARED_FLAGS` hem `A` panelindeki **T+X** etiketlerini hem de iki tarama planının ortak seçeneklerini belirler. Motor, port modu, özel port listesi ve ilgili motorun işlem süresi sınırı ortaktır. [Motor bazında kapsam](README.md#derin-taramada-ayar-sınırları) README’de yer alır.
- `avci/reports.py` / `avci/model.py`: `Device.tech` ve `TECH` sütunu ile httpx teknolojileri CSV/JSON/HTML raporlarında kalıcıdır; `reports.cells()` 9 alan döndürür, eski 8 sütunlu CSV/JSON dosyaları `TECH` boş kalacak şekilde geriye dönük okunur.
- `avci/deep.py`: Nmap `-oX` XML çıktısını IP/MAC/üretici, açık portlar, servis ürün/sürüm, `http-title`, `ssl-cert` CN ve diğer betik çıktılarıyla ayrıştırır; `devices_from_report()` bunları `Device` listesine, `deep_device_sections()` detay bölümlerine dönüştürür.
- Taramalar ayrı oturumda (`start_new_session=True`) çalışır. İptal, süreç grubuna önce `SIGTERM`, gerekirse `SIGKILL` gönderir. GUI olay döngüsü `tick` geri çağrısıyla çizim ve `Esc` kontrolü yapar.
- stdout ve stderr birleştirilir; `\r` ilerleme satırlarındaki `[n/6]` yüzdesi arayüz çubuğuna dönüştürülür. Renk kontrolleri temizlenir.
- `--deep` için `HOST_AVCISI_SUDO_STDIN=1` ortam değişkeni kullanılır. Betik `sudo -S -p ""` çalıştırır ve parola argv'ye veya ekrana yazılmadan yalnızca stdin'den verilir. Arayüz önce `sudo -n true` ile parola gerekip gerekmediğini yoklar; gerekiyorsa maskeli bir parola penceresi açar.
- `--deep-json` betiğin insan çıktısı yerine `__HOST_AVCISI_DEEP_JSON__` işaretçisi ve JSON üretmesini sağlar; Nmap XML geçici dosyada tutulup `bridge.py deep` ile ayrıştırılır. Nmap stderr'i başarılı taramada sessiz tutulur (NSOCK bind uyarıları dahil), hata durumunda gösterilir; hata/uyarı satırları işaretçiden önce kalabilir, arayüz JSON'u işaretçiden okur.
- Düşük Trafik Modunda Nmap'in raw-socket gerektiren `-sS -f --data-length 24 --source-port 53` seçenekleri yalnızca root iken eklenir; root olmayan düşük trafikli taramada `-sT -T2 --scan-delay 1s --max-retries 1 --randomize-hosts -Pn` kullanılır. Decoy (`-D`) kaldırıldı; `--min-rate` düşük trafik modunda kapalıdır. RustScan'ın varsayılan Nmap/script aşaması `--host-port` ile atlanır, böylece düşük trafikli tarama ikinci bir gürültü kaynağı üretmez.
- `sudo` ile çalıştırıldığında `reports.save()` ve üretici veritabanı güncellemesi, `SUDO_USER`/`SUDO_UID`/`SUDO_GID` bilgisiyle dosya sahipliğini çağıran kullanıcıya devreder. Devir hatasında raporun özel izinleri korunur ve hata bildirilir. Üretici listesi ancak geçici dosyanın sahiplik işlemi başarıyla tamamlanınca değiştirilir.

## GUI'de henüz alanı olmayan betik seçenekleri

| Betik özelliği | Mevcut GUI durumu |
| --- | --- |
| Ayrı host discovery işlemi | `T` ağ taraması keşfi betiğin içinde yapar; bağımsız bir "yalnızca host bul" düğmesi yoktur. |
| `--no-progress` | Betik çıktısı arayüzün ilerleme çubuğuna dönüştürülür; betiğin kendi çubuğu arayüzde gösterilmez. |
| Betik masaüstü bildirimi | `T` taraması tamamlanınca betik kendi bildirimini gönderir. Arayüzdeki `N` ayarı rapor kaydını etkiler. |
| Canlı satır satır `record` akışı | `T` sonuçları tarama bitişinde CSV'den yükler; her cihaz bulunduğu anda tabloya eklenmez. |

Mevcut `ScanOptions`/`Plan`/`Result` yapısı motor ve parametreleri taşır. Arayüz normal sonuçları CSV’den, derin sonuçları yapılandırılmış JSON çıktısından yükler.

## Doğrulama listesi

Aşağıdaki durumlar entegrasyon değişikliklerinde gözden geçirilmelidir:

- Tek IP normal ve düşük trafikli taraması
- Küçük CIDR taraması
- Motorun bulunmadığı ortamda anlaşılır hata
- Derin taramada sudo parolasının istenmesi, iptali ve yanlış parola hatası
- `--no-progress` ve bağımsız host discovery gibi yalnız CLI'da kalan seçeneklerin çalışmaya devam etmesi
- `T`/`X` sırasında süre aşımı ve kullanıcı iptali; önceki raporun korunması
- Boş host sonucu ve hatalı/eksik CSV'nin açık raporu bozmaması
- Birden çok eş zamanlı GUI oturumu
- CSV'de başlık, TLS ve etiket alanlarının sütun kaybetmeden yazılması
- `tests/test_report_details.py` ile aynı IP’de farklı web yanıtlarının, eksik durum kodlarının ve toplu Nmap sonuçlarının CSV, JSON ve HTML’de korunması
- `tests/test_options.py` ve `tests/test_scans.py` ile paneldeki **T** ve **T+X** etiketlerinin tarama planlarıyla tutarlı olması
- Root olmayan düşük trafikli taramanın Nmap hatasıyla kesilmemesi

## Güvenlik sınırı kaydı

3.9.7 sonrasında derin taramaya aktarılmayan motor ayarları ve kapsam kararı [güncel devir notunda](DEVIR_NOTU.md#397-sonrası-devir-kaydı) kayıtlıdır.

Devir notundaki eski sınır, önceki asistanın çalıştırılabilir ağ taramasını ve tespitten kaçınan iş akışlarını yeni arayüz üzerinden kolaylaştırmama kuralından kaynaklanıyordu. Bu devirde `--deep` ve `--stealth` arayüze bağlandı; kayıt tarihsel bilgi olarak burada duruyor.
