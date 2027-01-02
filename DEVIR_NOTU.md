# Host Avcısı · Devir notu

## Güncel durum

Terminal arayüzü ve Bash betiği birlikte çalışıyor. Güncel özellikler ve kalan işler için [GUI entegrasyon rehberine](GUI_ENTEGRASYON_REHBERI.md) bakın. İlk devirdeki eksiklerin kaydı bu belgenin sonunda yer alıyor.

- Her betik çalışması kendi geçici dizinini kullanır. Normal çıkış, hata ve yakalanabilen iptal sinyallerinde dizin temizlenir.
- Derin raporlar cihaz ayrıntılarını CSV ve JSON içinde saklar. Otomatik kayıt başarısız olursa sonuçlar ekranda kalır ve arayüz `F4` ile yeniden kaydetmeyi önerir.
- `A` paneli ayarları kullanıcıya özel bir JSON dosyasında saklanır. Hedef, parola ve düşük trafik modu oturumdan oturuma taşınmaz.

## 3.9.29 · Tarama kimliği ve ayar geçmişi

`avci/provenance.py` geçmiş tarama kayıtlarını doğrular, gösterir ve karşılaştırır. Terminal ayarlarından sadece tanımlı alanlar alınır. Betik, çalıştırmaya özel geçici dizininde sıfır baytıyla ayrılmış bir kayıt tutar. Rapor köprüsü kayıtları normal taramada envantere, derin taramada yapılandırılmış çıktıya aktarır. Ping kimliği terminal arayüzünde oluşturulur. Eski raporlar açılırken veya dışa aktarılırken yeni kimlik üretilmez. `tests/test_provenance.py` kayıtların korunmasını ve geriye uyumluluğu sınar.

## 3.9.28 · Ağ sağlığı raporları

Sonuç `Inventory.health` üzerinde taşınır. CSV’de ilk veri satırında `NETWORK_HEALTH_JSON`, JSON’da `network_health` alanı kullanılır. Yalnız ekran seçeneğinde durum ve devam onayı saklanır. İkinci rota örneği ve yerel ağ adresi yalnızca Ekran + rapor seçildiğinde dosyaya yazılır. `Integrity.of` tutarsız rotayı kısmi sonuç sayarak kayıp sayaçlarının artmasını önler.

## 3.9.27 · Tarama öncesi ağ sağlığı

Terminal arayüzünde `avci/routes.py` içindeki `assess_health` yerel hedefler için sistemin rota seçimini arayüz maskesiyle karşılaştırır. Rota bilgisi kapalıyken sorgu yapılmaz. İptal, önceki sonuçları korur. `tests/test_network_health.py` ağ geçidine özel rotanın eksik alt ağ rotasını gizlediği durumu ve onay akışını sınar.

## 3.9.26 · MAC eşleştirmesi ve doğrulanamayan adresler

Betik aynı çalışmadaki Nmap MAC kayıtlarına öncelik verir. Ardından yerel ARP kayıtlarını en yeniden en eskiye doğru kontrol eder. ARP ısıtma kapsamı değişmedi.

`avci/bridge.py` ek kimlik veya web bulgusu olmayan tek portlu 53/TCP kayıtlarını `Inventory.unconfirmed` içinde saklar. Bu durumda rapor bütünlüğü kısmi görünür. Eski raporlar açılırken yeniden sınıflandırılmaz.

## 3.9.25 · HTTPX ilerlemesi ve rapor konumu

`avci/web_progress.py` HTTPX’in işleme aldığı hedeflerle sonuç kaydı gelen benzersiz URL’leri ayrı sayar. Bağlantı hataları web servisi olarak raporlanmaz.

`avci/reports.py` varsayılan rapor yolunu `~/Documents/host_avcisi` olarak belirler. `sudo` oturumlarında ev dizinini işlemi başlatan kullanıcının kimliğinden bulur. İlk kayıtta eksik klasörleri oluşturur. `avci/integration.py` eski raporları geçmişte göstermek için önceki kayıt konumunu da okur.

## 3.9.24 · Ön keşif ilerlemesi

`avci/discovery_progress.py` Naabu’nun o çalıştırma için duyurduğu yerel metrik adresini okur. Panel, paket sayaçlarından ilerleme yüzdesini ve son ölçümlerden süre tahminini hesaplar. RustScan için yalnızca tamamlanmış çıktı satırlarındaki benzersiz cihazları ve IP–port çiftlerini sayar. Motor veya aşama değiştiğinde önceki ölçümler temizlenir.

## 3.9.23 · Aktif cihazın Nmap ilerlemesi

Naabu veya RustScan sonrasında `avci/deep_progress.py`, `active` olayıyla birlikte ilgili cihazın XML akışını izler. Genel sayaçlar yalnızca `result` veya `failed` olayı geldiğinde güncellenir. Böylece panel aynı cihazı iki kez saymaz. Cihaz değişiminde ve sonraki aşamalara geçişte önceki cihazın süre bilgisi temizlenir.

## 3.9.22 · Nmap aşama bilgisi

Doğrudan Nmap ile derin taramada panel açıkken betik iki saniyede bir durum bilgisi ister. `avci/deep_progress.py` XML akışındaki `taskbegin`, `taskprogress` ve `taskend` kayıtlarını cihaz sayaçlarından ayrı işler. Web veya rapor aşamasına geçilince geç gelen Nmap kayıtları ekrandaki süreyi değiştirmez.

## 3.9.21 · Derin tarama sayaçları

İşlem durumu açıkken `avci/deep_progress.py` oturuma özel geçici dizindeki olay günlüğünü ve XML kayıtlarını okur. Analiz kuyruğunda en az üç cihaz işlendikten ve en az bir saniye ölçüldükten sonra kalan süre tahmini gösterilir. Toplu Nmap taramasında hedef adres sayısı cihaz toplamı olarak kullanılmaz. Sayaç ve görünüm testleri `tests/test_deep_progress.py` dosyasındadır.

## 3.9.20 · Canlı durum paneli

`avci/progress.py` seçilen ayarları tarama planından alır. Panel, betiğin alt süreçlerini saniyede bir `ps` ile kontrol eder. Kısa süren veya erişilemeyen işlemler görünmeyebilir. Normal taramada ve düşük trafik modunda aşama bilgisi betiğin çıktısından, ping ilerlemesi tamamlanan adres sayısından gelir.

## 3.9.19 · Çalışma ortamları ve kimlik onayları

Kullanıcı onayları ayarların yanındaki `identity.db` dosyasında saklanabilir. **A** ile ortamı seçin, **C** ile kayıtları yönetin. **F3 → J** tekil eşleşmeyi onaylar. Çelişkilerde kullanıcı yeniden karar verene kadar kayıtlı geçmiş ayrı tutulur. Önceki sürümlerdeki oturum onayları otomatik aktarılmaz. [Kullanım ayrıntıları](README.md#çalışma-ortamları-ve-kalıcı-onaylar).

## 3.9.18 · Alternatif kimlik önerileri

- `avci/suggestions.py` MAC bilgisi eksik olduğunda yerel raporlardan adayları ve gerekçeleri çıkarır. Güven seviyeleri istatistiksel olasılık belirtmez.
- **Fark** ekranında **Enter** gerekçeleri açar. **J** ile verilen açık onay yalnızca oturumdaki geçmişi değiştirir. **F4** ile kaydedilen kopya sonraki otomatik taramalara kendiliğinden aktarılmaz.
- `tests/test_suggestions.py` onay, iptal, belirsiz eşleşmeler, filtreleme ve rapor tercihlerini kapsar.

## 3.9.17 · MAC öncelikli cihaz takibi

- `avci/identity.py` benzersiz MAC adreslerini önce eşleştirir. Aynı MAC birden fazla IP’de görülürse geçmişler birleştirilmez. MAC eksikse farklı IP’ler arasında kimlik bağı kurulmaz.
- `Entry.ip_history` adres değişikliklerini zamanıyla saklar. CSV’de `PREVIOUS_IP`, JSON’da `previous_ip` önceki adresi gösterir.
- `tests/test_identity.py` IP takasını, adresin başka bir cihaza verilmesini, geri dönüşü ve raporların yeniden açılmasını kapsar.

## 3.9.16 · Cihaz geçmişi

- `avci/timeline.py` karşılaştırılabilir otomatik raporlardan IP bazında geçmiş oluşturur. Bilinen MAC değişirse geçmiş yeniden başlar. MAC yoksa aynı IP’nin aynı cihaza ait olduğu doğrulanamaz.
- Takip varsayılan olarak açıktır. **Muhtemelen ayrıldı** için hem ardışık kayıp hem süre eşiği karşılanmalıdır. **Geri döndü** ilk yeniden görülmede gösterilir.
- Geçmiş, güncel envanterden ayrı olarak CSV’de `DEVICE_HISTORY_JSON`, JSON’da `device_history` alanında saklanır. Ayrıntılar ve sınırlar [cihaz geçmişi bölümünde](README.md#cihaz-geçmişi) yer alır.

## 3.9.15 · Tarama bütünlüğü

- `Inventory.integrity` başlangıç kapsamını, rapor filtresini ve taramanın durumunu taşır. Eski raporlarda durum bilinmiyorsa arayüz **Bilinmiyor** gösterir.
- **Fark** ekranında güncel kaydı eksik olan IP’ler **Doğrulanamadı** veya **Kapsam dışı** olarak görünür. **D** özetinde karşılaştırmayla belirlenen eksikler, raporda kayıtlı zaman aşımlarından ayrı sayılır.

## 3.9.14 · Kısmi sonuçlar ve rapor ayarları

- Nmap’in açıkça zaman aşımı bildirdiği adresler `Inventory.unconfirmed` içinde `timed_out` işaretiyle saklanır. Fark ekranı hangi raporda sonuç eksik olduğunu belirtir. Hiç kaydı olmayan adresler için zaman aşımı varsayılmaz.
- Arayüzde başlatılan derin taramanın hız profili ve süre sınırı tercihi `Inventory.deep_settings` ile korunur. Bu alan eski raporlarda boş kalır.

## 3.9.13 · Süre sınırları isteğe bağlı

Kullanıcı, taramanın zaman aşımıyla kesilip veri kaybetmemesi için 3.9.12’de eklenen süre sınırlarının varsayılan kapalı olmasını istedi:

- `A → Zaman aşımı sınırı` (yalnızca `X`, varsayılan **kapalı**) açık değilse Nmap’e `--script-timeout` veya `--host-timeout` gönderilmez; tarama Nmap kendiliğinden bitene kadar sürer.
- Anahtar açıldığında seçili hız profiline göre sınır uygulanır: `balanced`/`low_trace` → 60 sn script + 300 sn host; `aggressive` → 20 sn script + 120 sn host. Süre dolduğunda Nmap kısmi sonuç bırakabilir.
- Hız profilleri süre sınırı olmadan da çalışır: `balanced` kullanıcının Nmap timing/min-rate değerlerini kullanır; `aggressive` `-T4 --min-rate 3000 --max-retries 1`; `low_trace` `-T2 --version-light --max-retries 1` (min-rate yok).
- Normal `T` taraması ve Düşük Trafik Modu (`Z`) etkilenmez. `--timeout-limits` CLI bayrağıyla da açılabilir; ayar `settings.json` içinde saklanır.

## 3.9.12 · Derin tarama hız profilleri

Nmap NSE kategorileri (`discovery`, `vuln`, `auth`, `full`) yavaş çalışabildiği için derin taramaya yalnızca `X` için geçerli bir hız profili eklendi:

- `A → Tarama hız profili`: `balanced` (Dengeli, varsayılan), `aggressive` (Agresif) ve `low_trace` (Düşük iz). Ayar `settings.json` içinde saklanır; `--speed-profile` CLI bayrağıyla da verilir.
- `balanced`: Kullanıcının `--nmap-timing`/`--nmap-min-rate` değerleri korunur; ayrıca `--script-timeout 60s --host-timeout 300s` eklenir. Mevcut hız korunurken yavaş script ve host süreleri sınırlanır.
- `aggressive`: `-T4 --min-rate 3000 --max-retries 1 --script-timeout 20s --host-timeout 120s`. Daha hızlıdır; daha yüksek paket hızı ve daha kısa süre sınırı daha fazla iz bırakabilir. Derin taramada Nmap zamanlama/minimum hız alanlarını bu profil değerleriyle değiştirir.
- `low_trace`: `-T2 --version-light --max-retries 1 --script-timeout 60s --host-timeout 300s` (minimum hız zorlanmaz). Daha az servis probe’u ve daha düşük tempo kullanır; daha yavaş olabilir. `--version-light` versiyon tespitini ve buna bağlı NSE eşleşmesini bir miktar azaltabilir.
- Normal `T` taraması ve Düşük Trafik Modu (`Z`) değişmedi; `--speed-profile` normal plana eklenmez. `--script-timeout` tek script’i, `--host-timeout` bir host’u sınırlar; süre dolduğunda Nmap kısmi sonuç bırakabilir. Tüm Nmap profilleri yalnızca Nmap ile çalışır; yeni araç gerekmez.

## 3.9.10 · Nmap NSE profilleri

Yeni bir araç kurulmadan, yalnızca Nmap’in kendi yetenekleriyle ilk saldırı paketi eklendi:

- `A → Nmap NSE profili` yalnızca derin taramada (`X`) geçerlidir. Varsayılan `standard` mevcut altı betiği (`http-title,http-headers,http-server-header,ssl-cert,banner,ssh-hostkey`) aynen kullanır; `discovery` standart + `discovery`, `vuln` standart + `vuln`, `auth` standart + `auth`, `full` standart + `discovery` + `vuln` + `auth` kategorilerini çalıştırır.
- Normal `T` taraması ve Düşük Trafik Modu (`Z`) değişmedi. Profil ayarı `settings.json` içinde saklanır; normal tarama planına `--nse-profile` eklenmez.
- Cihaz detayında `VULNERABLE`, `State: VULNERABLE` veya `State: LIKELY VULNERABLE` bildiren NSE çıktıları **NSE BULGULARI** bölümünde özetlenir; `NOT VULNERABLE` satırları ve temel altı betik özet dışında kalır. Ham çıktılar **BETİK ÇIKTILARI** ve `deep_host.scripts` içinde korunur; HTML ve JSON/CSV raporlarına yansır.
- `discovery`/`vuln`/`auth`/`full` kategorileri daha yavaş veya daha gürültülü betikler içerebilir; bu yüzden varsayılan `standard` korunur.

İleride değerlendirilebilecek araçlar [dış araç entegrasyonları notunda](docs/dis-arac-entegrasyonlari.md) listelenir. Bu araçlar henüz uygulamaya eklenmedi ve kurulum için gerekli değildir.

## 3.9.9 · Devir kapsamı tamamlandı

Önceki devir notlarında ertelenen üç kapsam tamamlandı:

- **Derin taramada HTTPX:** Arayüzde `X` ile başlatılan derin tarama, Nmap aşamasından sonra aynı oturumun açık web portlarında HTTPX çalıştırır. URL, port, HTTP durum kodu, başlık, teknolojiler ve TLS CN `web_services` kaydında; CSV’de `HTTP_STATUS`/`WEB_JSON`, JSON’da `web_services`, cihaz detayında ve HTML’de korunur. HTTPX ayarları `T+X` kapsamına alındı; `--no-intel` iki taramada da geçerlidir. Önceki raporlardan HTTPX verisi okunmaz.
- **Aktif işletim sistemi tespiti:** `A → İşletim sistemi tespiti` (`X`, varsayılan kapalı) Nmap `-O --osscan-guess` çalıştırır. Tahminler ad, doğruluk, aile, üretici, tür ve nesil bilgisiyle `deep_host.os` altında saklanır. Cihaz detayında, HTML/CSV `DEEP_JSON`/JSON `deep_host` içinde ve fark ekranında güven yüzdesiyle gösterilir. Birincil tahmin ayrıca CSV’de altı `OS_*` sütununda yer alır.
- **Motor ayarlarının derin taramaya aktarımı:** Naabu hız/timeout/retry, RustScan ulimit/batch/sıra ve Nmap zamanlama/minimum hız derin plana eklendi. Naabu/RustScan alanları ön taramaya, Nmap alanları seçilen motordan bağımsız olarak Nmap servis aşamasına uygulanır. Böylece `A` panelindeki motor ve HTTPX alanlarının tamamı `T+X`, OS tespiti `X`, ARP ısıtma `T` kapsamındadır.

## 3.9.8 · Aktif işletim sistemi tespiti (OS Detect)

**Durum — 3.9.8’de uygulanmadı; 3.9.9’da tamamlandı.** Kullanıcı, derin taramada (`X`) aktif işletim sistemi tespitini ayarlar panelinden (`A`) açıp kapatmak istedi. Seçeneğin varsayılan olarak kapalı olması ve işletim sistemi tahmininin güven yüzdesiyle birlikte arayüzde, raporlarda ve fark ekranında gösterilmesi istendi. 3.9.9’da `os_detect` ayarı, `--os-detect` / `-O --osscan-guess`, XML ayrıştırması, cihaz detayı, rapor alanları ve fark karşılaştırması eklendi.

**Ret gerekçesi.** Codex, hedef cihazların ağ yanıtlarından işletim sistemi parmak izi çıkarmanın aracın aktif keşif yeteneklerini genişleteceğini değerlendirdi ve güvenlik sınırları nedeniyle bu entegrasyonu üstlenmedi. Bu karar Codex’in sağlayabildiği desteğin kapsamıyla ilgilidir. Projede teknik bir engel saptanmadı.

**3.9.8’deki durum.** Mevcut derin tarama Nmap’ten servis ve sürüm bilgisi alıyordu. Aktif işletim sistemi tespiti çalışmadığı için bu akışta işletim sistemi tahmini ve buna ait güven yüzdesi üretilmiyordu. Yalnızca mevcut çıktıyı okuyan bir seçenek açıldığında kullanıcıya yeni bir sonuç sunmayacaktı. Bu nedenle ayar 3.9.8’de eklenmemişti ve tarama davranışı değişmemişti. 3.9.9’da `-O --osscan-guess` etkinleştirildi, XML `<os>` eşleşmeleri ayrıştırıldı ve ayar paneli, cihaz detayı, raporlar ve fark ekranı bağlandı.

## 3.9.8 · Derin taramada HTTPX

**Durum — 3.9.8’de uygulanmadı; 3.9.9’da tamamlandı.** Normal taramada (`T`) isteğe bağlı çalışan HTTPX, derin taramada (`X`) çalışmıyordu. Kullanıcı, derin tarama sırasında da HTTPX’in aynı oturumda güncel veri toplamasını istedi. Her web servisinin URL’si, portu, HTTP durum kodu, başlığı, teknoloji bilgileri ve TLS sertifika adı arayüzde ve raporlarda korunmalı. 3.9.9’da derin taramanın yapılandırılmış (`--deep-json`) akışına, aynı oturumun XML’lerinden üretilen port listesiyle HTTPX eklendi; sonuçlar `web_services` olarak arayüz ve raporlara bağlandı.

**Ret gerekçesi.** Codex, HTTPX’i derin taramada otomatik olarak çalıştırmanın aktif ağ keşfi ve servis analizinin kapsamını genişleteceğini değerlendirdi. Bu nedenle kendi güvenlik sınırları kapsamında entegrasyonu üstlenmedi. Projede veya HTTPX’te bu entegrasyonu engelleyen teknik bir sorun saptanmadı.

**Veri güncelliği.** Kullanıcı önceki raporlardan veri aktarılmasını istemedi. 3.9.9 uygulamasında da HTTPX yalnızca aynı oturumun Nmap XML’lerindeki açık web portları üzerinde çalışır; eski HTTPX kayıtları güncel derin tarama bulgularıyla birleştirilmez.

## 3.9.7 sonrası devir kaydı

Dört raporlama ve ayar talebinin üçü 3.9.8’de tamamlandı. Derin taramaya motor ayarlarının aktarımı 3.9.9’da tamamlandı.

| Talep | Durum | Kullanıcıya etkisi |
| --- | --- | --- |
| Aynı IP’deki web servislerini koruma | Tamamlandı | HTTPX yanıtları ayrı kaydedilir. Aynı porttaki farklı URL’ler de korunur. |
| HTTP durum kodlarını saklama | Tamamlandı | Her yanıt kendi durum koduyla gösterilir. Eksik kodlar boş değer olarak saklanır. |
| Nmap port durumlarını koruma | Tamamlandı | Derin taramada bildirilen tekil ve toplu durumlar ayrı tutulur. Belirsiz sonuçlar açık port sayısını artırmaz. |
| Motor ayarlarını derin taramaya aktarma | Tamamlandı (3.9.9) | 3.9.8’de motor, port seçimi ve işlem süresi sınırları aktarılmıştı. 3.9.9’da Naabu hız/timeout/retry, RustScan ulimit/batch/sıra, Nmap zamanlama/minimum hız ve HTTPX seçenekleri de derin taramaya aktarılır. |

**Sonradan kapatılan kapsam.** Codex, aktif ağ keşfinin hızını, paralelliğini ve tarama sırasını değiştiren denetimleri derin taramaya genişletmeyi güvenlik sınırı nedeniyle üstlenmemişti. 3.9.9’da bu ayarların tamamı aktarıldı:

- **Naabu** hız, tek deneme zaman aşımı ve yeniden deneme sayısı `X` ön taramasına aktarılır.
- **RustScan** ulimit, grup boyutu ve tarama sırası `X` ön taramasına aktarılır.
- **Nmap** zamanlama ve minimum hızı `X` Nmap aşamasına her motorda aktarılır.

Bu alanlar `A` panelinde **T+X** etiketi taşır. Güncel davranış ve raporların kapsamı [README’de](README.md#derin-taramada-ayar-sınırları), veri alanları ve doğrulama adımları [entegrasyon rehberinde](GUI_ENTEGRASYON_REHBERI.md#dosya-yönetimi) kayıtlıdır.

## Önceki sürümlerde tamamlanan işler


- **Derin servis analizi:** Arayüzde `X` ile bir IP/CIDR alt ağı veya **Bulgular/Fark** sekmesinde seçili kayıt için `--deep --deep-json` çalıştırılır. Derin tarama `A` panelindeki motoru izler: `rustscan`/`naabu` önce açık portları bulur, Nmap yalnızca bu portlarda servis/sürüm ve betikleri çalıştırır; `nmap` doğrudan, `auto` zincirle çalışır. Seçilen port modu/listesi ve zenginleştirilmiş HTTP/TLS/banner/SSH betikleri kullanılır. Nmap XML'i (gerekirse `deep-merge` ile birleştirilerek) ayrıştırılıp normal tarama gibi **Bulgular** listesine yüklenir; detayda servis/sürüm, web başlığı, TLS CN ve betik çıktıları görünür. Zararsız NSOCK bind uyarıları gizlenir. Gerektiğinde sudo parolası maskeli olarak sorulur ve stdin'den her Nmap çağrısına aktarılır.
- **Düşük Trafik Modu:** `Z` Düşük Trafik Modunu açar/kapatır. Açıkken `T` ile başlatılan tam ağ taraması `--stealth --warm-arp` kullanır; sonuç CSV'si **Bulgular** sekmesinde açılır. Düşük gürültülü profil: ARP-only keşif (decoy/ek ping yok), Naabu hız ≤150 / retry ≤1 / thread 1, RustScan Nmap'siz rastgele sıra + batch ≤256, Nmap T2 + randomize/Pn/delay + root SYN-frag/source-port 53, HTTPX düşük eşzamanlılık + random-agent + retry 0. Düşük Trafik Modu ping ve derin taramayı değiştirmez.
- **Port taraması:** `T` artık betiğin keşif, port, HTTP/TLS ve raporlama akışını `A` panelinde seçilen motor ve ayarlarla başlatır; varsayılan motor `auto`, varsayılan port listesi betiğin 38 portluk listesidir.
- **Motor ve parametre seçimi:** Ana menüde `A` ile açılan panelden `auto`, `naabu`, `rustscan` veya `nmap` seçilir. Seçilen motora göre Naabu hız/timeout/retry, RustScan süre/ulimit/batch/sıra, Nmap zamanlama/min-hız ve HTTPX timeout/thread/hız limiti/yönlendirme ayarları düzenlenir; port listesi, ARP ısıtma ve HTTPX açma/kapama ortaktır.
- **Port tarama modları:** `A → Port modu` ile varsayılan 38 port, yaygın/kurumsal 100 port, 1–1023 well-known + yaygın yüksek portlardan oluşan 1089 portluk geniş set veya özel port/aralık listesi seçilir. `T` ve `X` aynı seçimi kullanır.
- **Emoji etiketler ve hostname:** Port, üretici, hostname ve intel etiketlerindeki emojiler arayüzde ve CSV/JSON raporlarında korunur; `label_from_intel` hostname’i de alır, derin tarama da `details.port_labels(ports, hostname)` ile aynı emoji kategori etiketlerini üretir.
- **Teknoloji sütunu ve merkezi derin rapor:** `httpx` teknolojileri `Device.tech` / `TECH` sütununda CSV, JSON, HTML ve cihaz detayında kalıcıdır. TUI derin taraması tamamlanınca sonuçlar merkezi rapor klasörüne CSV olarak otomatik kaydedilir ve rapor geçmişine eklenir.
- Düşük Trafik Modunda agresif kullanıcı ayarları tavanlanır; decoy kaldırıldı. Root olmayan Nmap taraması `-sT` ile çalışır, root iken SYN/parçalama/veri dolgusu/kaynak port 53 eklenir.

## Tarihçe · İlk devirdeki durum

Aşağıdaki tablo ilk devir anına aittir. Bu işlevlerin arayüze entegrasyonu daha sonra tamamlandı.

<details>
<summary>İlk devir kaydını göster</summary>

Kullanıcı, mevcut Bash betiğinin tüm seçeneklerini terminal arayüzünden seçip çalıştırmak istedi. Codex, bu betikteki aktif keşif ve tespitten kaçınma işlevlerini tek bir arayüzden çalıştırmayı kolaylaştıracağı için aşağıdaki entegrasyonları kendi güvenlik sınırları nedeniyle yapmadı. Bu karar kullanıcıdan veya projenin teknik gereksinimlerinden kaynaklanmadı.

| Arayüze bağlanmayan işlev | Kullanıcıya etkisi |
| --- | --- |
| Betiğin keşif motorları ve ARP önbelleğini trafikle yenileme | Arayüzde bağlı yerel ağ için standart ping kontrolü bulunuyor. Bu kontrol betiğin keşif motorlarını çalıştırmıyor. |
| Port taraması ve tarama motoru seçimi | Arayüzden motor, port listesi, hız, zaman aşımı veya yeniden deneme seçenekleriyle tarama başlatılamıyor. |
| Derin servis analizi ve canlı HTTP/TLS bilgisi toplama | Ayrıntı ekranı yalnızca raporda bulunan başlık, sertifika ve servis bilgilerini gösteriyor. |
| Kaynağı gizleme ve tespitten kaçınma seçenekleri | Düşük Trafik Modu görünmezlik garantisi vermez. |

Bu işlevler `host_avcisi.sh` dosyasından kaldırılmadı. İstenen tam entegrasyonun yukarıdaki bölümleri eksik kaldı.

</details>
