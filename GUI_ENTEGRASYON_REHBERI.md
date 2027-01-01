# Host Avcısı GUI entegrasyon rehberi

Bu belge, `host_avcisi.sh` içindeki özelliklerin terminal arayüzündeki güncel durumunu açıklar. Arayüze bağlanmayan betik özellikleri betikten kaldırılmadı; betik CLI olarak çalışmaya devam eder.

## Mevcut GUI akışı

`hostavcisi` veya `./host_avcisi.sh --ui` şu işlemleri sunar:

- IP ve CIDR girişi
- Ağ arayüzü adreslerini seçme (`L`); “Bu cihaz” yerine “Ağ arayüzü” adlandırması kullanılır
- Standart ping kontrolü; ping sonucunu durdurma ve önceki sonucu koruma
- `T` ile ağ taraması: betiğin keşif, port, HTTP/TLS ve raporlama akışını çalıştırır. `A` panelinde seçilen motor ve parametreler kullanılır; sonuç `--save` ile CSV'ye yazılır, yazılan yol stdout'tan doğrulanır ve rapor **Bulgular** sekmesinde açılır.
- `A` ile tarama ayarları: motor (`auto`/`naabu`/`rustscan`/`nmap`), **port modu** (`default` 38 / `top100` 100 / `well_known` 1089 / `custom`), ARP ısıtma, HTTPX istihbaratı ve motora göre Naabu hız/timeout/retry, RustScan süre/ulimit/batch/sıra, Nmap zamanlama/min-hız, HTTPX timeout/thread/hız limiti/yönlendirme alanları düzenlenir. Motor ayarları ve HTTPX seçenekleri **T+X** etiketiyle iki taramada da geçerlidir. **İşletim sistemi tespiti** **X** etiketiyle yalnızca derin taramada Nmap `-O --osscan-guess` çalıştırır ve varsayılan kapalıdır. **Nmap NSE profili** de **X** etiketlidir; varsayılan `standard` mevcut altı betiği korur, `discovery`/`vuln`/`auth`/`full` Nmap kategori betiklerini ekler. **Tarama hız profili** de **X** etiketlidir; `balanced` (Dengeli), `aggressive` (Agresif) ve `low_trace` (Düşük iz) derin Nmap aşamasının hız ve retry değerlerini belirler. **Zaman aşımı sınırı** da **X** etiketlidir; varsayılan kapalıdır, açılırsa profile göre script/host süresi sınırlanır. Port girişi yalnızca `custom` modda görünür. Değerler `avci/options.py` içinde doğrulanır; motor/port modu değişince bölümler dinamik güncellenir.
- `Z` ile Düşük Trafik Modu açma/kapatma. Açıkken `T` ağ taraması `--stealth --warm-arp` ile çalışır. Düşük Trafik Modu yalnızca betik taramasını etkiler; ping ve derin taramayı değiştirmez. Profil: ARP-only keşif (decoy/parçalama yok, ek ping yok), Naabu hız ≤150 / retry ≤1 / thread 1 / root SYN, RustScan `--host-port --scan-order random --tries 1` ve batch ≤256 (Nmap/script yok), Nmap T2 + `--scan-delay 1s --max-retries 1 --randomize-hosts -Pn` ve root iken `-sS -f --data-length 24 --source-port 53`, HTTPX thread ≤2 / timeout ≥5 / rate ≤5 / retry 0 / random-agent / yönlendirme kapalı. `A` panelindeki agresif değerler düşük trafik modunda tavanlanır.
- `X` ile derin tarama: **Betik** sekmesindeki IP/CIDR hedefi (`--deep <ip|cidr> --deep-json`) veya **Bulgular/Fark** sekmesindeki seçili kayıt için çalıştırılır. CIDR verildiğinde alt ağdaki tüm adresler taranır. Derin tarama `A` panelindeki motoru izler: `rustscan`/`naabu` önce açık portları bulur, Nmap yalnızca bu portlarda servis/sürüm ve betik çalıştırır; `nmap` seçiliyse doğrudan Nmap; `auto` Naabu → RustScan → Nmap zinciri. Seçilen port modu/listesi (`--port-mode`/`--ports`, `-p "$PORTS"`) ve NSE profili (`standard` mevcut altı betik; `discovery`/`vuln`/`auth`/`full` ek Nmap kategorileri) kullanılır. Tarama hız profili derin Nmap aşamasına hız/retry argümanları ekler: `balanced` kullanıcının Nmap zamanlama/minimum hızını korur; `aggressive` T4, 3000 pk/sn, 1 retry kullanır; `low_trace` T2, `--version-light`, 1 retry kullanır ve minimum hız zorlamaz. Süre sınırı varsayılan kapalıdır; **Zaman aşımı sınırı** açılırsa `balanced`/`low_trace` için 60 sn script + 5 dk host, `aggressive` için 20 sn script + 2 dk host uygulanır. Seçilen motorun tüm ayarları (Naabu hız/timeout/retry, RustScan ulimit/batch/sıra), Nmap zamanlama/minimum hız ve HTTPX timeout/thread/hız limiti/yönlendirme seçenekleri derin plana aktarılır. Nmap aşaması bittikten sonra **aynı oturumun** açık web portları HTTPX’e verilir; HTTPX ayarı kapalıysa (`--no-intel`) veya araç yoksa tarama Nmap bilgisiyle sürer. Nmap `-O` yalnızca **İşletim sistemi tespiti** açıksa çalışır. Betik Nmap XML'ini `avci/deep.py` ile yapılandırılmış JSON'a çevirir (motor destekli taramada XML'ler `deep-merge` ile birleştirilir); HTTPX TSV’si de aynı JSON’a cihaz başına `web_services` olarak eklenir. Arayüz bunu normal tarama gibi **Bulgular** tablosuna yükler ve merkezi rapor klasörüne `reports.save(..., script=True)` ile CSV yazar (geçmişte görünür). Detay ekranında servis/sürüm, işletim sistemi tahmini ve güven yüzdesi, HTTPX web servisleri (URL, port, HTTP durum kodu, başlık, teknoloji, TLS CN), web başlığı, TLS CN, NSE bulguları ve betik çıktıları görünür; fark ekranı OS değişimini gösterir. `F4` ile ayrıca dışa aktarılabilir. `NSOCK ERROR` uyarıları filtrelenir; servisi olmayan cihazlara sahte etiket yazılmaz.
- `T` ve `X` sırasında ilerleme/geçen süre, `Esc` ile iptal ve hata bildirimi; iptal veya hata önceki sonuçları korur
- `G` ve `S` varsayılan klasördeki otomatik CSV raporlarını kullanır. `F4` ile dışa aktarılan CSV ve JSON dosyaları `O` ile açılır.
- IP filtresi
- Bulgular ve bölümlü cihaz detayı: **Enter** ile CİHAZ (IP/ad/MAC/üretici/güven), ETİKETLER, AÇIK PORTLAR / SERVİSLER (port, yaygın servis adı, web adresi) ve WEB & TLS (web adresleri, başlık, TLS sertifikası, teknolojiler) bölümleri açılır; OS tespiti çalıştıysa İŞLETİM SİSTEMİ (tahmin ve güven yüzdesi, alternatifler veya Tespit edilemedi), HTTPX verisi varsa WEB SERVİSLERİ · HTTPX bölümü eklenir. Nmap NSE çıktıları BETİK ÇIKTILARI altında ham olarak kalır; `VULNERABLE`/`State: VULNERABLE` bildiren script’ler ayrıca NSE BULGULARI bölümünde özetlenir. `avci/details.py` bilinen alanları, hostname bağlamını ve emoji etiketlerini bu yapıya dönüştürür. Normal tarama etiketleri betikten emojiyle gelir; `label_from_intel` artık hostname’i de alır, `bridge.decode_rows` emojiyi silmez; derin tarama etiketleri `details.port_labels(ports, hostname)` ile aynı emoji kategorilerini kullanır.
- Bulgular tablosu genişliğe göre sütun genişliklerini içeriğe uyarlar; uzun port/etiketler taşmaz, dar ekranda Etiketler ve MAC sütunları sırayla gizlenir. Renkler sabit xterm-256 değerleridir: üst menü/başlıklar camgöbeği, etiketler kırmızı, portlar yeşil, IP adresleri camgöbeği, seçim camgöbeği zemin üzerinde siyahtır; mavi/mor metin vurgusu yoktur.
- İki raporu karşılaştırma
- CSV, JSON ve HTML dışa aktarma. HTML raporu cihaz satırlarını açıp kapatmak için yerleşik `details` ve `summary` öğelerini kullanır.
- MAC/OUI üretici sorgusu
- ARP'si çözülemeyen `(incomplete)` / `<incomplete>` kayıtları MAC/üretici placeholder'ı olarak gösterilmez; yalnızca bu placeholder'lardan oluşan boş satırlar rapor yüklenirken filtrelenir. Port, başlık veya başka cihaz bilgisi olan satırlar korunur.
- OUI veritabanını güncelleme
- Rapor bildirimi ve işlem durumu ayarı
- Ana menü klavye işlemleri: `P` ping, `T` ağ tara, `Z` düşük trafik modu, `X` derin tara, `L` ağ arayüzü, `Ctrl+F` filtreyi uygula, `Ctrl+L` filtreyi temizle; sağ karttaki `S/G/D/M/U/N/I` işlemleri ve `F1-F4` sekmeleri de kısayollarla çalışır.

## Dosya yönetimi

- `avci/approvals.py` yerel SQLite onaylarını ortam ve tarama kapsamına göre ayırır. `integration.capture_history` yalnızca yeni sonuçlarda `recall` çağırır. Raporu yeniden açmak veritabanını güncellemez. `Integrity.workspace` eski kayıtlarda **Varsayılan** kabul edilir. `tests/test_approvals.py` yeniden başlatma, süre, çelişki, yönetim ve otomatik rapor akışlarını denetler.
- `avci/suggestions.py` yerel kayıtları karşılaştırarak onaysız kimlik adaylarını üretir. CSV’de `IDENTITY_SUGGESTION_JSON`, JSON’da `identity_suggestion` cihaz düzeyinde aday IP’leri, güven seviyesini ve gerekçeleri taşır. Öneriler `previous_ip` alanını doldurmaz. `App.confirm_identity` yalnızca açık onaydan sonra `Timeline.join_confirmed` çağırır. `tests/test_suggestions.py` bu ayrımı ve ayarları sınar.
- `avci/identity.py` benzersiz MAC adreslerini IP eşleştirmesinden önce ayırır. `Entry.ip_history` zaman ve IP çiftlerini tutar. `Timeline.displaced`, adresi başka bir cihaza verilen MAC’lerin geçmişini cihaz sayısına eklemeden saklar. Önceki sürümlerdeki geçmiş kayıtları ilk adresi mevcut IP’den alır.
- `avci/timeline.py` rapor zamanına göre cihaz geçmişini hesaplar. `integration.capture_history` aynı klasördeki daha eski otomatik raporları inceler ve karşılaştırılabilir son geçmiş kaydında durur. CSV’de `DEVICE_HISTORY_JSON` ilk veri satırında, JSON’da `device_history` rapor düzeyindedir. Geçmiş kayıtları `devices` listesinden ayrıdır. `tests/test_timeline.py` eşikleri, geri dönüşü, kapsamı ve dosyaların yeniden açılmasını sınar.
- `avci/integrity.py` başlangıç ağını, rapor filtresini ve işlem durumunu tutar. CSV’de ilk veri satırındaki `SCAN_INTEGRITY_JSON` ile JSON’daki `scan_integrity` aynı yapıyı taşır. Sayılar görüntülenen kayıtlardan yeniden hesaplanır. Önceki raporda olup güncel raporda hiç kaydı olmayan adresler yalnızca karşılaştırma sırasında sayılır.
- `avci/coverage.py` içindeki `Inventory.port_scope` raporun özgün TCP profilini ve port listesini tutar. Bash, çözümlenmiş listeyi rapor köprüsüne ayrı argümanlarla iletir. CSV'de `PORT_MODE` ve `TCP_SCOPE` sütunları kullanılır. JSON'da `tcp_scope` rapor düzeyindedir. Profil bilgisi eksikse arayüz güncel ayarlardan kapsam tahmin etmez.
- Bash, her çalıştırmada `TMPDIR` altında benzersiz bir dizin oluşturur. `TMPDIR` boşsa `/tmp` kullanılır. Çıkışta yalnızca o çalışmanın dizini silinir.
- `avci/preferences.py`, `A` panelindeki ayarları doğrular ve kullanıcıya özel `host-avcisi/settings.json` dosyasını atomik olarak değiştirir. Varsayılan kök `~/.config` dizinidir. Mutlak `XDG_CONFIG_HOME` değeri önceliklidir.
- Derin cihaz kayıtları `Device.deep_host` alanında taşınır. CSV dışa aktarımı ayrıntı varsa `DEEP_JSON` sütununu ekler. JSON karşılığı `deep_host` alanıdır. Dokuz alanlı Bash aktarımı değişmedi. İki derin kaydın karşılaştırması cihaz özetine ek olarak ortak port ve protokollerin servis sürümlerini ve işletim sistemi tahminini kapsar. Ham betik çıktıları karşılaştırmaya katılmaz. HTTPX web servisleri `Device.web_services` alanındadır; `deep_host` içine kopyalanmaz.
- Otomatik kayıtta hata oluşursa cihazlar ekranda kalır. Kullanıcı `F4` ile tekrar kaydedebilir.

### Web yanıtları ve port durumları

| Veri | CSV | JSON | Görünüm |
| --- | --- | --- | --- |
| HTTPX yanıtları | `HTTP_STATUS` özeti ve `WEB_JSON` listesi | Cihazın `web_services` listesi | Cihaz ayrıntıları ve HTML |
| İşletim sistemi tahminleri | Birincil tahmin için `OS_*` sütunları, tüm tahminler için `DEEP_JSON` içinde `os` | `deep_host.os` | Cihaz ayrıntıları, HTML ve fark ekranı |
| Nmap’in tekil ve toplu port durumları | `DEEP_JSON` içinde `other_ports` ve `extra_ports` | `deep_host` içinde aynı alanlar | Cihaz ayrıntıları ve HTML |
| Doğrulanamayan hedefler | İlk veri satırında `NMAP_UNCONFIRMED_JSON` | Rapor düzeyinde `unconfirmed_hosts` | Altyapı özeti ve HTML |

`avci/web.py` HTTPX yanıtlarını IP’ye göre gruplar. `avci/bridge.py` geleneksel dokuz özet alanına ek olarak geçici dosyadan servis listesini okur; derin tarafta `HOST_AVCISI_DEEP_WEB` ile verilen aynı TSV’yi `deep_finish()` cihaz kayıtlarına ekler. Her `Device.web_services` kaydı URL, port, durum kodu, başlık, sertifika adı ve teknoloji bilgilerini taşır. Eksik HTTP durum kodu JSON’da `null`, ekranda `—` olur. Eski raporlarda bulunmayan servis listesi boş kabul edilir. Derin taramada HTTPX sonucu varsa cihaz özeti `title`/`tls`/`tech` alanları HTTPX’ten gelir; boş alanlarda Nmap betik değerleri korunur.

`avci/deep.py` Nmap `<os><osmatch>` eşleşmelerini ad, doğruluk, aile, üretici, tür ve nesil bilgisiyle `deep_host.os` altında saklar. `os` anahtarı yalnızca Nmap OS tespiti çalıştıysa bulunur; boş liste **Tespit edilemedi** olarak gösterilir. Eski raporlarda anahtar yoksa detay bölümü açılmaz. `validate_saved_host()` eski kayıtları kabul ederken yeni `os` alanını doğrular.

`Inventory.unconfirmed` kayıtları IP filtresine uyar ve cihaz sayısına eklenmez. Filtre sonucunda yalnızca bu adresler kaldığında CSV, rapor bilgilerini tek satırda korur. Toplu Nmap sonuçları tek tek portlara dağıtılmaz.

## Python tarafındaki uygulama

- `avci/services.py`, yerel açıklamaları ve `iana_tcp.json` içindeki servis adlarını birleştirir. `avci/roles.py` cihaz başına olası rolleri ve dayanaklarını hesaplar. Ham etiketler ve karşılaştırma alanları korunur. CSV'de `POSSIBLE_ROLES` sütunu varsa kapsam sütunlarından önce gelir. JSON'da `possible_roles` her cihazın içindedir.

- `avci/html_report.py` cihaz ayrıntılarını terminalle aynı bölüm işlevlerinden alır. Derin raporun betik çıktıları HTML’de 180 karakterle sınırlanmaz. `avci/report.css` dosyası dışa aktarım sırasında HTML içine gömülür.

- `avci/scanner.py`: hedef, komut argümanları ve `--deep` sudo parolasını tutan `Plan`; çocuk süreç sonucu için `Result`. Betik `/bin/bash` ile argüman dizisi üzerinden, kabuk yorumu olmadan başlatılır.
- `avci/options.py` ayarları doğrular. `SHARED_FIELDS` hem `A` panelindeki **T+X** etiketlerini hem de iki taramada geçerli ayar alanlarını belirler. `shared_args(opts, deep=True)` motor ayarlarını derin plana, `httpx_args(opts)` HTTPX seçeneklerini iki plana aktarır. Nmap zamanlaması ve minimum hızı yalnızca Dengeli profilde **T+X** olarak gösterilir. Diğer profillerde bu iki alan **T** etiketini alır. `Plan.deep_settings` tarama başlangıcındaki hız profilini ve süre sınırı tercihini `Inventory.deep_settings` üzerinden rapora taşır. `os_detect` yalnızca derin taramaya `--os-detect` olarak gider. `nse_profile` (`standard`/`discovery`/`vuln`/`auth`/`full`), `speed_profile` (`balanced`/`aggressive`/`low_trace`) ve `timeout_limits` `DEEP_ONLY_FIELDS` içindedir; varsayılan dışındaki profil değerleri derin plana `--nse-profile` / `--speed-profile`, `timeout_limits` ise `--timeout-limits` olarak eklenir. Normal `option_args()` çıktısı bu alanları içermez. [Kapsam](README.md#derin-taramada-ayar-sınırları) README’de yer alır.
- `avci/reports.py` / `avci/model.py`: `Device.tech` ve `TECH` sütunu ile httpx teknolojileri CSV/JSON/HTML raporlarında kalıcıdır; `reports.cells()` 9 alan döndürür, eski 8 sütunlu CSV/JSON dosyaları `TECH` boş kalacak şekilde geriye dönük okunur.
- `avci/deep.py`: Nmap `-oX` XML çıktısını IP/MAC/üretici, açık portlar, servis ürün/sürüm, `http-title`, `ssl-cert` CN, `<os>` eşleşmeleri ve diğer betik çıktılarıyla ayrıştırır; `devices_from_report()` bunları `Device` listesine, HTTPX `web_services` listesiyle birlikte dönüştürür, `deep_device_sections()` detay bölümlerine (İŞLETİM SİSTEMİ, NSE BULGULARI, WEB SERVİSLERİ · HTTPX dahil) çevirir. `nse_findings()` port/host script çıktılarından `VULNERABLE`/`State: VULNERABLE`/`State: LIKELY VULNERABLE` bildirenleri kısa özetler; `NOT VULNERABLE` satırlarını ve temel altı betiği dışarıda bırakır.
- Taramalar ayrı oturumda (`start_new_session=True`) çalışır. İptal, süreç grubuna önce `SIGTERM`, gerekirse `SIGKILL` gönderir. GUI olay döngüsü `tick` geri çağrısıyla çizim ve `Esc` kontrolü yapar.
- stdout ve stderr birleştirilir; `\r` ilerleme satırlarındaki `[n/6]` yüzdesi arayüz çubuğuna dönüştürülür. Renk kontrolleri temizlenir.
- `--deep` için `HOST_AVCISI_SUDO_STDIN=1` ortam değişkeni kullanılır. Betik `sudo -S -p ""` çalıştırır ve parola argv'ye veya ekrana yazılmadan yalnızca stdin'den verilir. Arayüz önce `sudo -n true` ile parola gerekip gerekmediğini yoklar; gerekiyorsa maskeli bir parola penceresi açar.
- `--deep-json` betiğin insan çıktısı yerine `__HOST_AVCISI_DEEP_JSON__` işaretçisi ve JSON üretmesini sağlar; Nmap XML geçici dosyada tutulup `bridge.py deep` ile ayrıştırılır. NSE profili Nmap `--script` listesine eklenir (`standard` mevcut altı betik; `discovery`/`vuln`/`auth`/`full` kategori ekleri). Hız profili `DEEP_NMAP_ARGS` içindeki Nmap hız/retry argümanlarını belirler: `balanced` kullanıcının timing/min-rate değerlerini kullanır; `aggressive` `-T4 --min-rate 3000 --max-retries 1`; `low_trace` `-T2 --version-light --max-retries 1` (min-rate yok). `--timeout-limits` verilmedikçe `--script-timeout`/`--host-timeout` eklenmez; verilirse balanced/low_trace 60s/300s, aggressive 20s/120s. Nmap aşamasından sonra bu oturumun XML’lerindeki açık web portları HTTPX’e verilir; `bridge.py web` çıktısı TSV olarak `deep_finish()` tarafından JSON’a eklenir. Nmap `-O --osscan-guess` yalnızca `--os-detect` ile eklenir. Nmap stderr'i başarılı taramada sessiz tutulur (NSOCK bind uyarıları dahil), hata durumunda gösterilir; hata/uyarı satırları işaretçiden önce kalabilir, arayüz JSON'u işaretçiden okur.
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
- `tests/test_deep_engine.py` ile motor ayarlarının Naabu/RustScan/Nmap argümanlarına, HTTPX’in aynı oturumun portlarına ve `--os-detect` seçeneğinin Nmap `-O --osscan-guess` argümanlarına aktarılması
- `tests/test_report_details.py` ve `tests/test_deep.py` ile derin HTTPX servislerinin, OS tahminlerinin, güven yüzdesinin ve fark ekranının korunması
- NSE profillerinin `T`/`Z` bayraklarını değiştirmeden yalnızca derin plana eklenmesi, `--script` listesine dönüşmesi ve pozitif/NOT VULNERABLE çıktılarının ayrılması (`tests/test_options.py`, `tests/test_scans.py`, `tests/test_deep.py`, `tests/test_deep_engine.py`)
- Hız profillerinin yalnızca derin plana eklenmesi ve Nmap timeout/retry/hız argümanlarını belirlemesi; `balanced`/`aggressive`/`low_trace` için `tests/test_options.py`, `tests/test_scans.py`, `tests/test_deep_engine.py`
- Zaman aşımı sınırlarının varsayılan kapalı olması; `--timeout-limits` yalnızca açıldığında `--script-timeout`/`--host-timeout` eklenmesi (`tests/test_options.py`, `tests/test_scans.py`, `tests/test_deep_engine.py`, `tests/test_preferences.py`)
- Root olmayan düşük trafikli taramanın Nmap hatasıyla kesilmemesi

## Güvenlik sınırı kaydı

3.9.7 sonrasında kısmen aktarılan motor ayarları ile 3.9.8’de ertelenen OS tespiti ve derin HTTPX, 3.9.9’da tamamlandı. Kapsam ve geçmiş kararlar [devir notunda](DEVIR_NOTU.md) kayıtlıdır.

Devir notundaki eski sınır, önceki asistanın çalıştırılabilir ağ taramasını ve tespitten kaçınan iş akışlarını yeni arayüz üzerinden kolaylaştırmama kuralından kaynaklanıyordu. Bu devirde `--deep` ve `--stealth` arayüze bağlandı; kayıt tarihsel bilgi olarak burada duruyor.
