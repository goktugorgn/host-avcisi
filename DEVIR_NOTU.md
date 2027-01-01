# Host Avcısı · Devir notu

## Güncel durum

Terminal arayüzü ve Bash betiği birlikte çalışıyor. Güncel özellikler ve kalan işler için [GUI entegrasyon rehberine](GUI_ENTEGRASYON_REHBERI.md) bakın. İlk devirdeki eksiklerin kaydı bu belgenin sonunda yer alıyor.

- Her betik çalışması kendi geçici dizinini kullanır. Normal çıkış, hata ve yakalanabilen iptal sinyallerinde dizin temizlenir.
- Derin raporlar cihaz ayrıntılarını CSV ve JSON içinde saklar. Otomatik kayıt başarısız olursa sonuçlar ekranda kalır ve arayüz `F4` ile yeniden kaydetmeyi önerir.
- `A` paneli ayarları kullanıcıya özel bir JSON dosyasında saklanır. Hedef, parola ve düşük trafik modu oturumdan oturuma taşınmaz.

## 3.9.7 sonrası devir kaydı

Dört raporlama ve ayar talebinin üçü tamamlandı. Derin taramaya motor ayarlarının aktarımı kısmen tamamlandı.

| Talep | Durum | Kullanıcıya etkisi |
| --- | --- | --- |
| Aynı IP’deki web servislerini koruma | Tamamlandı | HTTPX yanıtları ayrı kaydedilir. Aynı porttaki farklı URL’ler de korunur. |
| HTTP durum kodlarını saklama | Tamamlandı | Her yanıt kendi durum koduyla gösterilir. Eksik kodlar boş değer olarak saklanır. |
| Nmap port durumlarını koruma | Tamamlandı | Derin taramada bildirilen tekil ve toplu durumlar ayrı tutulur. Belirsiz sonuçlar açık port sayısını artırmaz. |
| Motor ayarlarını derin taramaya aktarma | Kısmi | Motor ve port seçimine ek olarak Naabu ve RustScan işlem süresi sınırları aktarıldı. Aşağıdaki ayarlar yalnızca normal taramada geçerli. |

**Açık kalan kapsam.** Codex, aktif ağ keşfinin hızını, paralelliğini ve tarama sırasını değiştiren denetimleri derin taramaya genişletmeyi güvenlik sınırı nedeniyle üstlenmedi. Bu sınırlama Codex’in sağladığı desteğe aittir. Kullanıcı bu ayarların aktarılmasını istemişti.

- **Naabu** için hız, tek denemenin zaman aşımı ve yeniden deneme sayısı `X` taramasına aktarılmıyor.
- **RustScan** için açık dosya sınırı, grup boyutu ve tarama sırası `X` taramasına aktarılmıyor.
- **Nmap** için zamanlama ve minimum hız `X` taramasına aktarılmıyor.

Bu alanlar `A` panelinde **T** etiketi taşır. Mevcut davranış ve raporların kapsamı [README’de](README.md#derin-taramada-ayar-sınırları), veri alanları ve doğrulama adımları [entegrasyon rehberinde](GUI_ENTEGRASYON_REHBERI.md#dosya-yönetimi) kayıtlıdır.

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
