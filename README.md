<p align="center">
  <img src="assets/logo.png" width="450" alt="Host Avcısı">
</p>

[![Google Gemini](https://img.shields.io/badge/Google%20Gemini-886FBF?logo=googlegemini&logoColor=fff)](#)
[![Bash](https://img.shields.io/badge/Bash-4EAA25?logo=gnubash&logoColor=fff)](#)
[![Speed](https://img.shields.io/badge/Performance-Optimized-red.svg)](#)
[![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux-lightgrey.svg)](#)
[![Version](https://img.shields.io/badge/version-3.9.29-blue.svg)](#sürüm-geçmişi)
[![Python ve Bash testleri](https://github.com/goktugorgn/host-avcisi/actions/workflows/inventory.yml/badge.svg?branch=main)](https://github.com/goktugorgn/host-avcisi/actions/workflows/inventory.yml)
[![Author](https://img.shields.io/badge/Geli%C5%9Ftirici-G%C3%B6ktu%C4%9F%20%C3%96rg%C3%BCn-blue?style=flat-square)](#)
[![License](https://img.shields.io/badge/lisans-MIT-blue.svg)](#)

# Host Avcısı 3.9.29

**Host Avcısı**, macOS ve Linux üzerinde çalışan bir ağ keşif ve altyapı analiz aracıdır. Bash betiği cihaz ve servis bilgilerini raporlar. Türkçe terminal arayüzünde yerel ağın erişilebilirliğini kontrol edebilir, betiğin ağ taramasını normal veya düşük trafik modunda başlatabilir, bir IP veya CIDR alt ağı için derin tarama yapabilir, eski CSV raporlarını açabilir ve iki tarih arasındaki değişiklikleri inceleyebilirsiniz.

[Özellikler](#özellikler) · [Düşük Trafik Modu](#düşük-trafik-modu) · [Port tarama modları](#port-tarama-modları) · [Tek satırda kurulum](#tek-satırda-kurulum) · [Terminal görünümü](#terminal-görünümü) · [Kullanım örnekleri](#kullanım-örnekleri) · [Seçenekler](#seçenekler) · [Örnek çıktı](#örnek-çıktı) · [Sürüm geçmişi](#sürüm-geçmişi)

## Ekran görüntüleri

### Ana ekran

![Host Avcısı ana ekranında hedef girişi ve tarama seçenekleri](assets/ana-ekran.png)

### Tarama bulguları

![Bulgular sekmesinde sekiz örnek cihazın IP ve MAC adresleri, açık portları ve servis etiketleri](assets/bulgular.png)

*Görsellerdeki ağ ve cihaz bilgileri kurgusaldır.*

## Özellikler

### Bash betiği

| Özellik | İşlev |
| --- | --- |
| Çoklu motor desteği | Betik Naabu, RustScan ve Nmap ile çalışır. Arayüzde `A` ile motor (`auto`, `naabu`, `rustscan`, `nmap`) ve o motora ait parametreler seçilir. |
| Port tarama modları | Varsayılan 38 port; yaygın/kurumsal 100 port; 1–1023 well-known + yaygın yüksek portlardan oluşan 1089 portluk geniş set; özel port/aralık listesi. `T` ve `X` aynı seçimi kullanır. |
| Temel tarama ve derinlemesine analiz | Standart sonuçlarda açık portlar, `--deep` analizinde servis ve sürüm ayrıntıları yer alabilir. Arayüzde `X` ile IP/CIDR veya seçili kayıt için başlatılır; sonuçlar normal tarama gibi **Bulgular** listesine düşer. |
| Web ve TLS bilgileri | ProjectDiscovery httpx entegrasyonu web başlıklarını, teknoloji bilgilerini ve sertifika ayrıntılarını değerlendirir. Normal taramada ve arayüzdeki derin taramada (`X`) aynı oturumun açık portları kullanılır. Teknolojiler `TECH` sütununda CSV/JSON/HTML raporlarına yazılır; her web yanıtı cihaz detayında URL, port, HTTP durum kodu, başlık, teknoloji ve TLS CN ile görünür. |
| İşletim sistemi tespiti | `A` panelindeki **İşletim sistemi tespiti** anahtarı varsayılan kapalıdır ve yalnızca derin taramayı (`X`) etkiler. Açıkken Nmap `-O --osscan-guess` çalıştırılır; tahmin ve güven yüzdesi cihaz detayında, raporlarda ve fark ekranında gösterilir. Sonuç yoksa **Tespit edilemedi** yazılır. |
| Nmap NSE profili | Yeni araç gerekmeden derin taramada (`X`) Nmap script kategorileri seçilir: `standart`, `keşif`, `zafiyet`, `kimlik doğrulama`, `geniş`. Varsayılan `standart` mevcut altı betiği aynen kullanır; `T` ve Düşük Trafik Modu değişmez. Pozitif NSE çıktıları cihaz detayında **NSE BULGULARI** bölümünde özetlenir. |
| Tarama hız profili | Derin taramada (`X`) Nmap aşamasının hız/iz dengesi seçilir: `Dengeli`, `Agresif`, `Düşük iz`. Script/host süre sınırı isteğe bağlıdır ve varsayılan kapalıdır; normal `T` ve `Z` etkilenmez. |
| Düşük Trafik Modu | Arayüzde `Z` ile açılır; `T` ile başlatılan ağ taraması `--stealth --warm-arp` kullanır. Düşük hız, SYN/bağlantı taraması, ARP-only keşif, rastgele sıra ve düşük HTTPX eşzamanlılığı; agresif `A` ayarları tavanlanır. Ağda görünmezlik garantisi vermez. |
| Normal taramada MAC | Betik aynı taramadaki Nmap MAC kaydına öncelik verir. Bulamazsa tarama boyunca okuduğu yerel ARP kayıtlarında tam IP eşleşmesi arar. Önbellekten yeni hedef eklemez. |
| Yalnızca 53/TCP | Yeni normal ve düşük trafik raporlarında MAC, cihaz adı veya web bulgusu olmayan bu adresler cihaz sayısına eklenmez. **D · Altyapı özeti → Doğrulanamadı** altında ve raporlarda saklanır. Gerçek DNS sunucuları da bu gruba girebilir. |
| MAC ve üretici bilgisi | Yerel IEEE OUI listesiyle üretici eşleştirmesi yapar. ARP tablosunda çözülemeyen `(incomplete)` / `<incomplete>` kayıtları MAC/üretici olarak yazılmaz; yalnızca bu placeholder bilgilerden oluşan boş satırlar rapor açılırken atlanır. Yerel olarak atanmış bir adres (LAA) rastgele oluşturulmuş olabilir; bu adreslerde üretici bilgisi yanıltıcı olabilir. |
| İlerleme ve bildirimler | Betik işlem aşamasını ve geçen süreyi gösterir. Desteklenen sistemlerde işlem bitince masaüstü bildirimi gönderir. |
| Excel uyumlu CSV | Kaydedilen raporlar 3.9 arayüzünde doğrudan açılır. Etiketlerdeki emojiler ve `TECH` sütunu korunur. |

### Akıllı etiketleme ve altyapı özeti

Betik, üretici, hostname ve servis bilgilerine göre bir cihaza birden fazla etiket verebilir; etiketler emojiyle birlikte arayüzde ve CSV/JSON raporlarında korunur. Hostname’deki `nas`, `printer`, `camera`, `gateway`, `ilo`, `esxi`, `mail`, `dns`, `web`, `db` gibi bağlamlar etiketlere eklenir. **Bulgular** sekmesinde bir satırı seçip **Enter** ile bölümlü cihaz detayını açın: IP/ad/MAC/üretici/güven puanı, etiketler, her açık port için yaygın servis adı ve web adresi, ayrıca raporda varsa web başlığı, TLS sertifikası (CN) ve teknolojiler ayrı bölümlerde gösterilir. Derin tarama da port kategorilerine ve hostname’e göre aynı emoji etiketlerini üretir. Port-servis eşleşmeleri yaygın portlara dayalı ipuçlarıdır; kesin servis bilgisi için başlık, banner veya sertifika gerekir. Uzun listelerde `↑↓` / `PgUp` / `PgDn` ile kaydırın.

| Etiket örnekleri | Anlamı |
| --- | --- |
| 🛠️ iLO · IPMI · iDRAC | Sunucu yönetim arabirimleri |
| 🏗️ Enterprise | Kurumsal donanım |
| 🧊 ESXi · Proxmox | Sanallaştırma platformları |
| NAS · Storage | Ağ depolama sistemleri |
| 📹 CCTV · IoT | Kamera ve bağlı cihazlar |
| 🍎 Apple/AirPlay | Apple cihazları ve medya servisleri |

**D** ile açılan özet, cihaz ve açık port toplamlarının yanında kurumsal donanım, IoT, sanallaştırma, depolama, ağ ekipmanı ve Apple/AirPlay sayılarını gösterir. Kategoriler rapordaki etiketlerden hesaplanır. Aynı cihaz farklı kategorilerde sayılabilir.

### Ortamda en sık görülen servisler

**D** ile açılan altyapı özetinde aşağı kaydırarak en çok cihazda açık görülen 100 TCP portuna bakabilirsiniz. HTML raporunda aynı tablo cihazların üstünde yer alır. Her cihaz bir port için bir kez sayılır. Eşitlikte küçük port numarası önce gelir. IP filtresi listeye de uygulanır. Sonuçlar yalnızca açık rapordaki gözlemleri kapsar. **Yaygın 100** ise sabit bir port profilidir. [Nmap'in sıklık verileri](https://nmap.org/book/port-scanning-options.html) farklı bir örnekleme dayanır.

**Enter** ile cihaz ayrıntılarında 🌍 DNS, 🎫 Kerberos, 📇 LDAP ve 📂 SMB gibi olası servisleri inceleyebilirsiniz. Derin kayıtlarda servis veya ürün bilgisi varsa öncelik bu bilgidedir. [IANA kayıtları](https://www.iana.org/assignments/service-names-port-numbers/) bir portun standart kullanımını açıklar. Çalışan uygulamayı tek başına doğrulamaz. Örneğin [mDNS](https://www.rfc-editor.org/info/rfc6762/) UDP kullanır ve aynı numarada görülen TCP kaydı mDNS olarak etiketlenmez.

[Yerel sözlük](avci/services.py) için kurumsal başvuru kaynakları arasında [Microsoft Windows ve Active Directory](https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/service-overview-and-network-port-requirements), [Kubernetes](https://kubernetes.io/docs/reference/networking/ports-and-protocols/), [RabbitMQ](https://www.rabbitmq.com/docs/networking), [Salt](https://docs.saltproject.io/salt/install-guide/en/latest/topics/before-you-start/check-network-ports.html) ve [Prometheus](https://prometheus.io/docs/guides/node-exporter/) belgeleri bulunur. Rapor görüntülemek için internet bağlantısı gerekmez.

### 🧭 Servis sözlüğü ve olası cihaz rolleri

Geniş profildeki 1.089 TCP portunun her biri için sözlükte bir servis ipucu veya kayıt durumu bulunur. 1–1023 aralığındaki [IANA TCP dizini](avci/iana_tcp.json), [resmî kayıt dosyasından](https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv) üretildi. Dizin 682 adlandırılmış, 282 atanmamış, 48 ayrılmış, 7 özel kullanım, 2 kaydı kaldırılmış ve 2 TCP kaydı bulunmayan port içerir. Aynı numaradaki birden fazla ad saklanır. Yerel açıklama varsa gösterimde öncelik alır.

| Simge | Rapordaki anlamı |
| --- | --- |
| 📘 | IANA tarafından kaydedilen servis adı veya adları |
| ⚪ / 🚧 | Atanmamış veya ayrılmış numara |
| 🏢 / 🗃️ | Özel kullanım veya kaldırılmış kayıt |
| ❔ | TCP kaydı veya sınıflandırma için yeterli bilgi yok |

**D** özetinde ve HTML raporunda olası roller cihaz sayılarıyla gösterilir. **Enter** ile rolün hangi servis, ürün veya port bilgisine dayandığını görebilirsiniz. Bir cihaz hem 🌍 DNS hem 📇 dizin hizmeti sunabilir. Her rol için bir kez sayılır. Örneğin tek başına 9100 numarası yazıcı sınıflandırması için yeterli değildir. **Fark** ekranı ham bulguları karşılaştırır. Sözlük güncellemeleri cihaz değişikliği sayılmaz.

CSV'deki `POSSIBLE_ROLES` sütunu rol adlarını, JSON'daki `possible_roles` alanı adlarla birlikte dayanakları içerir. Rapor yeniden açıldığında uygulama rolleri özgün bulgulardan hesaplar. Ping raporları bu sınıflandırmanın dışındadır.

Sözlüğü güncellemek için [dönüştürücüye](tools/build_iana.py) yerel IANA CSV dosyasını verin. `python3 tools/build_iana.py service-names-port-numbers.csv > /tmp/iana_tcp.json` komutu kaynak adresi ve SHA-256 özetiyle yeni bir dizin üretir. Mevcut dizini değiştirmeden önce farkları inceleyin.

### 3.9 terminal arayüzü

- **Betik** sekmesi yerel adres seçimini, otomatik maske önerisini, ping kontrolünü ve rapor filtrelerini bir araya getirir.
- **Canlı durum paneli** geniş terminalde çalışan araçları ve seçilen ayarları yan yana, dar terminalde alt alta gösterir. **D** ayar ayrıntılarını, **L** son olayları, **H** yardımı açıp kapatır. **Esc** veya **Q** işlemi iptal eder. Ana ekranda **I** kapalıysa panel sade görünümle açılır.
- **Seçilen motor** tarama başlatılırken istenen tercihtir. **Çalışan** satırı yalnızca bu betiğin alt süreçlerinde gözlenen araçları gösterir. Yerel süreçler saniyede bir örneklendiğinden çok kısa süren veya erişilemeyen araçlar görünmeyebilir. Ping tamamlanan adresleri, normal ve düşük trafik taramaları betiğin bildirdiği aşamayı gösterir. Derin taramada gözlenen araca göre aşama gösterilir. Aşama numarası kalan süreyi ölçmez.
- **Naabu ön keşfi** sırasında **I** açıkken desteklenen Naabu sürümleri geçici bir yerel metrik servisi açar. Panel yalnızca o çalıştırmanın duyurduğu yerel adresten saniyede bir sayaç okur. Yüzde, Naabu’nun paket sayacının bildirdiği toplama oranıdır. **ETA** son ölçümlerin hızına göre hesaplanan ön keşif süresidir. Sonraki cihaz analizini kapsamaz. Sayaçlar alınamazsa veya yeterli ilerleme yoksa süre alanında **—** görünür.
- **RustScan ön keşfi** sırasında panel geçen süreyi, açık port bildirilen cihaz sayısını ve benzersiz IP–port çifti sayısını gösterir. Bu sonuçlar toplam iş miktarını göstermediği için yüzde ve süre tahmini verilmez.
- **HTTPX web analizi** normal, düşük trafik ve derin taramada **I** açıkken URL ilerlemesini gösterir. Panel, desteklenen sürümlerde HTTPX’in saniyelik istatistiklerinden işleme alınan URL sayısını okur. HTTPX bu sırada geçici bir yerel metrik servisi açabilir. **≥** yalnızca alt sınırın doğrulanabildiğini, **—** yeterli veri olmadığını belirtir.
- **Tamamlanan** sayısı yanıt veya açık hata kaydı gelen benzersiz giriş URL’lerini kapsar. 404 ve 500 dahil HTTP durum kodları yanıt sayılır. Bağlantı hataları ve zaman aşımları hata sayılır, web servisi olarak raporlanmaz. Kalan URL’ler henüz sonuçlanmamış olanlardır. Yüzde ve **HTTPX ETA** tamamlanan URL’lere dayanır. Tahmin için en az iki sonuç ve bir saniyelik ölçüm gerekir. Yarım kalan işlemler otomatik olarak tamamlanmış sayılmaz.
- **Derin tarama sayaçları** işlem durumu açıkken görünür. Ön keşif tamamlanınca toplam, analize alınan cihaz sayısıdır. Kalan sayıdan başarılı sonuçlar, açıkça bildirilen zaman aşımları ve belirsiz sonuçlar düşülür. Yüzde, işlenen kuyruk payıdır. En az üç işlem ve bir saniyelik ölçümden sonra ortalama işlem süresine göre **Analiz ETA** (dakika:saniye) gösterilir. Web ve rapor aşamaları bu tahmine dahil değildir.
- **Nmap aşama ilerlemesi** derin taramada **I** açıkken görünür. Naabu veya RustScan sonrasında **Analiz ETA** tüm cihaz kuyruğunun kalan süresini gösterir. **Aktif cihaz** bölümünde ise yalnızca o IP için çalışan Nmap aşamasının yüzdesi ve süre tahmini yer alır. Uygulama iki saniyede bir durum bilgisi ister. Panel, Nmap’in son bildirdiği aşama adını, yüzdesini, kalan süreyi ve yerel bitiş saatini gösterir. Bu değerler yalnızca ilgili aşamayı kapsar. Yeni aşamada yüzde baştan başlayabilir. Bildirilmeyen değerler **—** olarak görünür.
- **Toplu Nmap analizinde** panel tamamlanmış XML kayıtlarını geldikçe sayar. Adres sayısı cihaz sayısından ayrı gösterilir. Bilinmeyen toplam ve kalan için **?**, süre tahmini yapılamayan aşamalar için **—** görünür. Çıktı toplu yazılırsa sayaçlar da toplu güncellenir.
- **T Ağ tara** betiğin keşif, port, HTTP/TLS ve raporlama akışını çalıştırır. **Z Düşük Trafik Modu** açıkken bu tarama `--stealth --warm-arp` ile başlar. Sonuç CSV'si Betik raporu olarak kaydedilir ve **Bulgular** sekmesinde açılır.
- **A Tarama ayarları**: Ana menüden açılan panelde motor ve **Port modu** seçilir. Seçime göre yalnızca ilgili ayarlar gösterilir: **Naabu** hızı/timeout/retry/üst süre, **RustScan** süre/ulimit/batch/sıra, **Nmap** zamanlama/min hız, **HTTPX** istihbaratı/timeout/thread/hız limiti/yönlendirme. Motor ayarları ve HTTPX seçenekleri **T+X** etiketiyle iki taramada da geçerlidir; **İşletim sistemi tespiti** **X** etiketiyle yalnızca derin taramada Nmap `-O --osscan-guess` çalıştırır ve varsayılan kapalıdır. **Nmap NSE profili** de yalnızca derin taramada geçerlidir; varsayılan **Standart** mevcut altı betiği korur, diğer profiller Nmap `discovery`, `vuln` ve `auth` kategorilerini ekler. **Tarama hız profili** yalnızca derin taramada geçerlidir: **Dengeli** mevcut Nmap hız ayarlarınızı kullanır, **Agresif** daha hızlıdır, **Düşük iz** daha az probe gönderir. **Zaman aşımı sınırı** varsayılan kapalıdır; açıldığında seçili hız profiline göre script/host süre sınırı uygular. ARP ısıtma **T** kapsamındadır. Port modu `Özel liste` iken port/aralık alanı görünür; diğer modlarda gizlenir. `↑↓` alan seçer, `←→`/`Enter`/boşluk değeri değiştirir, yazı alanlarına doğrudan yazılır, `^R` varsayılanlara döndürür, `Esc` doğrulayıp kaydeder. Motor seçimi `auto` iken zincirdeki tüm araçların ayarları görünür.
- **X Derin tarama** bir IP veya CIDR alt ağı üzerinde betiğin `--deep --deep-json` akışını çalıştırır. **Betik** sekmesinde IP/CIDR girerek (örnek `192.168.2.15/32` veya `192.168.2.0/24`) ya da **Bulgular/Fark** sekmesinde bir kaydı seçerek kullanabilirsiniz. Derin tarama `T` ile seçilen **aynı motoru ve port modunu/listesini** kullanır: `rustscan` veya `naabu` seçiliyse önce o motor açık portları bulur, Nmap yalnızca bulunan portlarda `-sV` ve `http-title`, `http-headers`, `http-server-header`, `ssl-cert`, `banner`, `ssh-hostkey` betiklerini çalıştırır; `nmap` seçiliyse doğrudan Nmap derin taraması yapılır; `auto` aynı Naabu → RustScan → Nmap zincirini izler. **Nmap NSE profili** seçimi bu betik listesine Nmap kategorileri ekler. **Tarama hız profili** derin Nmap aşamasının hız/iz dengesini belirler; süre sınırı varsayılan kapalıdır ve açılmadıkça tarama kesilmez. Tüm motor ayarları ve HTTPX seçenekleri de derin plana aktarılır. Nmap aşaması bittikten sonra aynı oturumun açık web portları HTTPX’e verilir ve her web yanıtı URL, port, HTTP durum kodu, başlık, teknoloji ve TLS CN ile `web_services` kaydına eklenir; `İşletim sistemi tespiti` açıksa Nmap OS tahminleri güven yüzdesiyle `deep_host.os` altında toplanır. Nmap XML sonucu ayrıştırılır ve normal taramadaki gibi **Bulgular** tablosu açılır: IP, MAC/üretici, açık portlar ve emoji servis etiketleri. Bir cihazda **Enter** ile detayda servis/sürüm (örnek `OpenSSH 9.6`), işletim sistemi tahmini, HTTPX web servisleri (URL, port, HTTP durum kodu, başlık, teknoloji, TLS CN), web başlığı, TLS sertifikası (CN), teknolojiler, NSE bulguları ve betik çıktıları görünür. Nmap'in zararsız `NSOCK ERROR` bind uyarıları listede gösterilmez; servisi olmayan cihazlarda sahte “Derin” etiketi yazılmaz. TUI derin taraması tamamlanınca sonuçlar merkezi rapor klasörüne CSV olarak otomatik kaydedilir ve rapor geçmişine eklenir; `F4` ile ayrıca CSV/JSON/HTML dışa aktarılabilir.
- **Bulgular** sekmesinde eski Bash raporlarını, **Fark** sekmesinde iki rapor arasındaki değişiklikleri görebilirsiniz.
- **Çıktı** sekmesinden Excel için CSV, tekrar işlemek için JSON veya tarayıcıda okumak için HTML kaydedebilirsiniz.

Arayüz ve betik aynı üretici listesini ve CSV biçimini kullanır. `T` ile başlatılan ağ taraması, `A` panelinde seçilen motoru ve parametreleri kullanır (varsayılan `auto`). `T` ve `X` işlemleri `Esc` ile iptal edilebilir; iptal veya hata açık sonuçları değiştirmez.

### Tarama kimliği ve ayarları

**F2 → H** ile açık raporun tarama kimliğini, UTC başlangıç zamanını, hedefini, modunu, yetki bilgisini ve Host Avcısı sürümünü inceleyin. **D** altyapı özetinde seçilen ve çalışan motor görünür. **F3 → B** ile önceki raporu seçip **H** tuşuna basın. Önce farklı veya bir tarafta eksik olan ayarlar, ardından iki taramanın ayrı kayıtları gösterilir. Cihazlar aynı olsa da tarama koşulları farklı olabilir. Benzersiz kimlik ve zaman fark sayısına dahil edilmez.

- **Seçilen motor** tarama başındaki tercihtir. **Çalışan motor** port keşfinde son kullanılan motordur. Otomatik seçim, başka motora geçiş ve analiz aşamaları ayrı kaydedilir. Örneğin RustScan sonrasında servis analizi için Nmap çalışması bir motor değişikliği sayılmaz.
- **Ayarlar** o andaki tüm panel tercihlerini içerir. Başka modlara ait ayarlar da saklanır. **Uygulanan** satırları betiğin kaydettiği çalışma değerleridir. Bir aracın ayarlarının listelenmesi o aracın çalıştığını göstermez. Kullanılan araçlar ayrıca listelenir.
- Kimlik ve ayarlar CSV’nin ilk veri satırında `SCAN_INFO_JSON`, JSON’da `scan_info` ve HTML’de **Tarama kimliği ve ayarları** bölümündedir. Filtreleme, boş sonuç veya yeniden dışa aktarma tarama kimliğini değiştirmez. Sudo parolası, ham komut satırı ve ortam değişkenlerinin tamamı kaydedilmez.
- Eski raporlarda yalnızca kayıtlı veriler kullanılır. Eksik bilgiler **Bilinmiyor** olarak gösterilir. Araç sürümleri mevcut Nmap çıktısından veya yerel Homebrew kurulum kaydından okunabildiğinde saklanır. Sürüm öğrenmek için araçlar yeniden çalıştırılmaz.

### Ağ ve rota bilgisi

Terminal arayüzünde `A` ile ayarları açıp `↑` ile son satırdaki **Ağ ve rota bilgisi** seçeneğine geçin. `←` ve `→` ile seçin, `Esc` ile kaydedin. Seçim sonraki oturumlarda da geçerlidir.

| Seçim | Ekranda | Otomatik CSV ve F4 çıktıları |
| --- | --- | --- |
| Kapalı (varsayılan) | Rota sorgulanmaz ve gösterilmez | Yeni taramalarda kontrol durumu **Kapalı** olarak kaydedilir |
| Yalnız ekran | Güncel veya raporda bulunan rota bilgisi | Yalnızca sağlık durumu ve devam onayı kaydedilir. Rota adresleri ve arayüz kaydedilmez. |
| Ekran + rapor | Aynı bilgiler | Sağlık durumu, devam onayı ve varsa iki rota örneği kaydedilir |

**Betik** sekmesinde `V` ile önizlemeyi yenileyip ayrıntıları açın. Bilgiler tarama başlarken tekrar sorgulanır. **Bulgular** ve **Çıktı** sekmelerinde `V` tarama başlangıcındaki kaydı gösterir. **Fark** sekmesinde iki raporun rotalarını karşılaştırabilirsiniz. Eski dosyalara güncel rota eklenmez.

**Tarama öncesi ağ sağlığı** — Rota bilgisi açıkken terminal arayüzü ping, normal, düşük trafik ve derin tarama öncesinde yerel hedefin rotasını arayüz maskesiyle karşılaştırır. İlk adres ağ geçidi olabilir. Bu nedenle uygun bir alt ağda orta bölümden ikinci bir adres de kontrol edilir. Beklenmedik bir ağ geçidi veya farklı arayüz görülürse **İptal et** seçili gelir. **Taramaya devam et** yalnızca o çalıştırmayı onaylar. Ağ ayarları değişmez. Mevcut engelleme kuralları geçerlidir. Arayüz veya rota bilgisi okunamazsa tutarsızlık doğrulanamaz.

**Sonuçlar ve cihaz geçmişi** — `F2` listesinde ağ sağlığı ve varsa doğrulanamayan adres sayısı, `D` altyapı özetinde kontrol ayrıntıları, `F3` ekranında önceki ve güncel raporun durumları, `F4` ekranında dışa aktarılacak durum görünür. Cihazlar aynı kalsa bile ağ sağlığı karşılaştırması görünür. Rota tutarsızlığına rağmen devam ettiğinizde rapor **Kısmi** sayılır. Görülmeyen cihazların kayıp sayacı artmaz. Sonraki tam tarama mevcut sayaçtan devam eder. Kontrol kapalıysa, gerçekleştirilemediyse veya hedef yerel ağ dışındaysa bu durumlar ayrı gösterilir.

CSV’nin ilk veri satırındaki `NETWORK_HEALTH_JSON` alanı ve JSON’daki `network_health` nesnesi tarama anındaki sonucu saklar. `continued` yalnızca uyarıdan sonra açıkça devam edildiğinde doğrudur. HTML raporunda **Ağ sağlığı** bölümünü kullanın. Eski raporlar açıldığında **Kayıt yok** gösterilir. Geçmişe dönük rota sorgusu yapılmaz.

- Önizleme ve ana rota kaydı için hedef IP veya CIDR içindeki ilk kullanılabilir örnek adres esas alınır. Alt ağdaki diğer adreslerin rotaları farklı olabilir. Kontrol hedefe paket göndermez. Bir rotanın bulunması erişim veya tüm trafiğin VPN'den geçtiği anlamına gelmez.
- Linux'ta sistemin bildirdiği tercih edilen kaynak IP, macOS'ta arayüzün tek bir IPv4 adresi varsa o adres gösterilir. **Olası VPN / tünel** etiketi arayüz adından tahmin edilir. `L` adres ve maske seçer. Trafiği arayüze sabitlemez.
- Rota bilgisi açıkken yalnızca doğrulanmış yerel arayüz eşleşmelerinde maske önerilir. Uzak bir IP kendiliğinden `/24` kapsamına genişlemez. `P` yalnızca doğrudan bağlı özel yerel ağlar içindir. Yönlendirilmiş veya tünel olarak algılanan rotalarda ARP tabanlı Düşük Trafik Modu başlatılmaz. İşletim sistemi örnek adres için rotanın olmadığını veya engellendiğini bildirirse tarama başlatılmaz. Sorgu çalıştırılamazsa **Rota okunamadı** görünür.
- Rota kaydı hedefi, örnek adresi, bağlantı türünü ve bilinen arayüz, IP ve ağ geçidi bilgilerini içerir. CSV'de `ROUTE_JSON`, JSON'da `route` ve HTML'de ayrı bir bölüm kullanılır. Paylaşmadan önce kayıt ayarını kontrol edin. Ayarı kapatmak önceden yazılmış dosyaları değiştirmez.

### Tarama süresi ve trafik

`D` özetinde, `F4` ekranında ve HTML raporunda süre saat, dakika, saniye ve milisaniye olarak görünür. Süre taramanın tamamına aittir. Trafik alanında ölçülen bölüm ayrıca belirtilir. Bir IP filtresi uygulamak veya raporu yeniden kaydetmek süreyi ve bayt değerlerini değiştirmez. Eski dosyalara sonradan ölçüm eklenmez.

- **Nmap ham çıkış** alanı ağ ve derin taramada Nmap'in kendi sonuç özetinde bildirdiği gönderimleri gösterir. Betik bu özeti almak için mevcut Nmap çağrılarına `-v` ekler. Yalnızca başarıyla biten çağrıların son sayaçları toplanır. Nmap boyutu MB cinsinden yuvarlamışsa yalnızca kesin paket sayısı gösterilir.
- **Kısmi** ifadesi bu sayacın kapsamını belirtir. Naabu, RustScan, HTTPX, uygulama bağlantıları ve alınan yanıtlar bu değere eklenmez. Nmap'in ham paket sayacı her çalıştırmada bulunmaz. Doğrulanmış veri yoksa **Ölçülemedi** görünür. Program ek yetki istemez ve ağ arayüzü toplamını kullanmaz.
- **Ping** için her komut hem veri boyutunu hem paketin gönderildiğini bildirirse, gönderilen veri baytları ayrıca gösterilir. Bu değer başlıkları ve yanıtları içermez. Tek bir sonuç bile eksikse bu alan boş kalır.
- **CSV** dosyasında `SCAN_DURATION_MS`, `SCAN_TRAFFIC_BYTES`, `NMAP_RAW_SENT_PACKETS`, `NMAP_RAW_SENT_BYTES` ve `PING_PAYLOAD_SENT_BYTES` alanları yer alır. Değerler her satırda tekrarlanır ve satırlar arasında toplanmamalıdır. **JSON** içinde `scan_metrics` nesnesi kullanılır. Kısmi sayaçlar mevcut olsa bile doğrulanamayan genel toplam CSV'de **Ölçülemedi**, JSON'da `null` olarak saklanır. Sayısal `0` yalnızca ölçülen sıfır baytı ifade eder.

### Düşük Trafik Modu

Bu mod yalnızca `T` ile başlatılan taramanın yoğunluğunu sınırlar. Toplam veri miktarının azalacağını veya taramanın fark edilmeyeceğini garanti etmez.

`Z` açıkken arayüz `--stealth --warm-arp` kullanır. Düşük Trafik Modu, `A` panelindeki agresif değerleri tavanlayarak düşük ve yavaş bir profil uygular:

- **Keşif:** Yalnızca ARP tabanlı `nmap -sn -PR -T2 --max-retries 1 --randomize-hosts`; decoy ve parçalama yok, ardından ikinci bir paralel ping taraması yapılmaz. `--warm-arp` yoksa yalnızca mevcut ARP önbelleği kullanılır.
- **Naabu:** hız en fazla 150 paket/sn, retry en fazla 1, tek worker thread; root iken SYN, değilse CONNECT. ARP listesi varsa `-Pn` ile ikinci host discovery atlanır; port ve host sırası karıştırılır.
- **RustScan:** `--host-port --no-banner` ile Nmap/script çalıştırmadan yalnız port sonucu; `--scan-order random`, `--tries 1`, batch en fazla 256. Linux + root ise SYN, diğer durumlarda CONNECT.
- **Nmap:** zamanlama en fazla T2 (T0/T1 korunur), `--scan-delay 1s`, `--max-retries 1`, `--randomize-hosts -Pn`, karıştırılmış port listesi; `--min-rate` kapatılır. Root iken `-sS -f --data-length 24 --source-port 53`, değilse `-sT`.
- **HTTPX:** thread en fazla 2, timeout en az 5 sn, hız limiti en fazla 5 istek/sn, retry 0, rastgele User-Agent, tarayıcı benzeri başlıklar, 2–11 sn rastgele başlangıç gecikmesi ve güncelleme kontrolü kapalı. Yönlendirme takibi düşük trafik modunda kapalıdır; `A` panelindeki daha düşük hız/thread değerleri korunur.

### Port tarama modları

`A → Port modu` alanındaki seçim `T` ağ taramasına ve `X` derin taramasına aynı şekilde uygulanır:

| Mod | Portlar | Kullanım |
| --- | --- | --- |
| **Varsayılan 38** | Betiğin mevcut kurumsal/SaaS/IoT odaklı 38 portu | Hızlı günlük tarama; mevcut davranış |
| **Yaygın 100** | Kimlik, dizin, ağ, web, e-posta, veritabanı ve altyapı servisleri için seçilmiş 100 port | Sabit kurumsal profil |
| **🧭 Well-known + yaygın** | `1–1023` aralığı ve 66 yüksek port (toplam 1.089 TCP portu) | Yaygın 100 profilinin tamamını içerir. UDP kapsam dışıdır. |
| **Özel liste** | Sizin girdiğiniz `22,80,443` veya `8000-8100` biçimli liste | Belirli servis/aralık taraması |

Port modu seçimi motorun hız/timeout ayarlarından bağımsızdır; `well_known` modu `top100` ve varsayılan portları da kapsar. CLI karşılığı `--port-mode default|top100|well_known|custom` ve özel mod için `--ports <liste>` şeklindedir. Eski `--ports <liste>` kullanımı geriye dönük olarak `custom` moduna dönüşür.

## Kurulum

### Tek satırda kurulum

İlk indirme için Git ve Bash gerekir. Komutu kendi kullanıcınızla çalıştırın. Kurulum eksik bağımlılıkları listeler ve paket kurmadan önce izin ister. Varsayılan yanıt **Hayır**.

```bash
git clone --depth 1 --branch main https://github.com/goktugorgn/host-avcisi.git "$HOME/.local/share/host-avcisi" && bash "$HOME/.local/share/host-avcisi/install.sh"
```

**Başlatmak için** herhangi bir dizinden şu komutu kullanın.

```bash
"$HOME/.local/bin/hostavcisi"
```

Kurulum, Git kopyasını `~/.local/share/host-avcisi` altında tutar ve `~/.local/bin/hostavcisi` bağlantısını oluşturur. Bu nedenle proje klasörünü yerinde bırakın. Aynı adlı başka bir dosya veya bağlantı varsa kurulum onu koruyarak durur. Başlatıcı kullanıcı dizinine kurulur. Kabuk ayarları değiştirilmez ve tarama başlatılmaz. Linux sistem paketleri için paket yöneticisi `sudo` isteyebilir.

`~/.local/bin` zaten `PATH` içindeyse **`hostavcisi`** yazmanız yeterlidir. Aksi halde aşağıdaki satırı mevcut terminalde çalıştırın. Kalıcı olması için aynı satırı Zsh kullanıyorsanız `~/.zshrc`, Bash kullanıyorsanız `~/.bashrc` dosyanıza ekleyebilirsiniz.

```bash
export PATH="$HOME/.local/bin:$PATH"
```

### Bağımlılık kontrolü

Proje dizininde aşağıdaki komutları kullanabilirsiniz.

| Komut | İşlem |
| --- | --- |
| `bash install.sh` | Eksikleri gösterir. Onay verirseniz paket yöneticisiyle kurmayı dener, tekrar denetler ve başlatıcıyı hazırlar. |
| `bash install.sh --check` | Yalnızca kontrol eder. Eksik varsa çıkış kodu 1 olur. |
| `bash install.sh --no-deps` | Sistem paketlerine dokunmadan mevcut Python ortamıyla başlatıcıyı kurar. |

Kurulum Python 3.9+ ve `curses` desteğini, Git, curl, Nmap, Naabu, RustScan ve ProjectDiscovery HTTPX komutlarını denetler. Linux’ta ayrıca `ip`, `ping` ve `arp` kontrol edilir. Python HTTPX istemcisi ProjectDiscovery aracı olarak kabul edilmez. Bazı Linux dağıtımlarında bu araç [`httpx-toolkit`](https://www.kali.org/tools/httpx-toolkit/) adıyla sunulur.

- **macOS** üzerinde mevcut Homebrew kullanılır. Homebrew otomatik kurulmaz. Paket listesinde [Nmap](https://formulae.brew.sh/formula/nmap), [Naabu](https://formulae.brew.sh/formula/naabu), [RustScan](https://formulae.brew.sh/formula/rustscan) ve [HTTPX](https://formulae.brew.sh/formula/httpx) bulunur.
- **Linux** üzerinde APT, DNF ve pacman desteklenir. Homebrew zaten varsa ortak paketler için tercih edilir. Linux sistem araçları dağıtımın paket yöneticisiyle kurulur.
- Paket bulunabilirliği dağıtıma ve etkin depolara bağlıdır. Betik yeni paket deposu eklemez. Bulunamayan veya kurulamayan araçlar son kontrolde listelenir. Python ortamı uygunsa yerel rapor arayüzü yine kurulabilir.

### GitHub güncellemesi

**İlk açılışta** uygulama GitHub’da güncelleme kontrolü için izin ister. **Hayır** varsayılandır. Bir yanıt seçildiğinde yalnızca sorunun gösterildiği bilgisi, ayar klasöründeki `update-asked` dosyasına kaydedilir. Sonraki açılışlarda arka planda kontrol yapılmaz.

Ana ekranda **Y** tuşuna basarak veya **Uygulama güncelle** seçeneğine gelip **Enter** ile kontrolü başlatabilirsiniz. Terminalden de şu komutu kullanabilirsiniz.

```bash
"$HOME/.local/bin/hostavcisi" --upgrade
```

Onay verdiğinizde uygulama GitHub’daki `main` dalının son commit kimliğini sorgular. Kimlik farklıysa o commit’in sürüm numarasını `raw.githubusercontent.com` üzerinden okumayı dener. Güncellemeyi indirip yüklemek için **ayrıca onay** gerekir.

Sağ üstte kurulu sürümün altında **son başarılı kontrolün** sonucu görünür. Uygulama güncelse yeşil **Güncel** yazısı, güncellemeyi ertelediyseniz sarı **Güncel sürüm v…** bilgisi gösterilir. Daha yüksek bir sürüm doğrulanamazsa kısa commit kimliği görünür. İlk başarılı kontrole kadar bu satır boş kalır.

Arayüzden veya terminalden yapılan kontrolün sonucu ayar klasöründeki `update-check.json` dosyasına kaydedilir. Uygulama yeniden açıldığında GitHub’a bağlanmadan bu sonucu gösterir. **Y** ile ertelediğiniz güncellemenin yükleme onayına dönebilir veya **GitHub’da yeniden kontrol et** seçeneğini kullanabilirsiniz.

Güncelleme tamamlandığında uygulamayı kendiniz yeniden açın. Bu işlem bağımlılıkları güncellemez. **U** yalnızca IEEE üretici listesini günceller.

Güncelleyici resmi GitHub deposunun `main` dalında çalışır ve yalnızca ileri yönde güncelleme yapar. Yerel değişiklikler, başka bir dal veya farklı bir uzak depo varsa işlem durur. Yerel `mac-vendor.txt` güncellemesi, gelen değişikliklerle çakışmadığı sürece korunur. Ayarlar ve raporlar silinmez.

**Önceki kurulumlarda** `--upgrade` henüz yoksa kendi proje klasörünüzde `git pull --ff-only` ile yeni kodu bir kez alın ve `bash install.sh` çalıştırın.

### Çalıştırma gereksinimleri

Arayüz için en az **68 sütun × 21 satır** boyutunda UTF-8 destekli terminal gerekir. Arayüz için Python 3.9 veya üzeri ve `curses` desteği gerekir. Yerel raporları incelemek için `pip` ya da `sudo` gerekmez. Ağ ve derin tarama için `nmap` gerekir. Diğer araçlar ilgili özelliklere göre isteğe bağlıdır.

Proje klasöründe `./hostavcisi` ve `./host_avcisi.sh --ui` aynı arayüzü açar. Kayıtlı bir envanteri açmak için `./hostavcisi rapor.csv` kullanabilirsiniz.

## Terminal görünümü

Pencerenin genişliği değiştikçe paneller yeniden boyutlanır. Logo solda, sürüm bilgisi sağda kalır. Aşağıdaki önizleme 110 × 24 boyutundaki başlangıç ekranını gösterir.

```text
  ░█░█░█▀█░█▀▀░▀█▀░░░░░█▀█░█░█░█▀▀░▀█▀░█▀▀░▀█▀                                              v3.9.29 ·  UTF-8
  ░█▀█░█░█░▀▀█░░█░░▄▄▄░█▀█░▀▄▀░█░░░░█░░▀▀█░░█░
  ░▀░▀░▀▀▀░▀▀▀░░▀░░░░░░▀░▀░░▀░░▀▀▀░▀▀▀░▀▀▀░▀▀▀
  HOST AVCISI     local network console
   F1/K Betik   F2/E Bulgular   F3/F Fark   F4/R Çıktı
  ──────────────────────────────────────────────────────────────────────────────────────────────────────────
  ┌─ KAPSAM ───────────────────────────────────────┐   ┌─ İŞLEMLER ────────────────────────────────────────┐
  │ IP ve alt ağ                                   │   │ Betik işlemleri                                   │
  │ IPv4 adresi veya CIDR                          │   │  S  Son betik raporu    U  OUI güncelle           │
  │                                                │   │  G  Rapor geçmişi       N  Kayıt bildirimi   …    │
  │ Alt ağ  /  maske                               │   │  D  Altyapı özeti       I  İşlem durumu      …    │
  │  otomatik                                      │   │  M  MAC üreticisi       T  Ağ tara                │
  │  P Ping başlat  Ctrl+F Filtrele                │   │  Z  Düşük Trafik Modu Kapalı                      │
  │  L Ağ arayüzü   Ctrl+L Temizle                 │   │  X  Derin tarama         Y  Uygulama güncelle     │
  └────────────────────────────────────────────────┘   └───────────────────────────────────────────────────┘
    IP girin veya L ile ağ arayüzü seçin. A: Ayarlar
    Motor: auto   ·   normal   ·   A ile tarama ayarlarını düzenleyin


  ──────────────────────────────────────────────────────────────────────────────────────────────────────────
  Betik raporu seçilmedi   ·   0 cihaz   ·   0 açık port

  P Ping  T Tara  Z Düşük trafik  X Derin  A Ayarlar  L Ağ  Q Çık
  ^F Filtre  ^L Temizle  Tab/Oklar  Enter Onayla  F1-F4 Sekme
                                                          ● Yönetici yetkisi yok · Gerektiğinde sudo önerilir
```

Ana menünün sağ altındaki gösterge uygulamanın geçerli yetkisini gösterir. Yönetici yetkisi etkinse yeşil renkte `sudo` veya `root` görünür. Normal kullanıcı olarak çalışırken gösterge kırmızıdır. Önceden girilmiş bir sudo parolası göstergenin rengini değiştirmez. Menüyü ve kayıtlı raporları açmak için yönetici yetkisi gerekmez.

Renkler sabit xterm-256 değerleridir; tema bağımsız olarak okunur ve mavi/mor ton içermez. Üst logo, menü ve başlıklar camgöbeği, etiketler okunaklı kırmızı, portlar yeşil, IP adresleri camgöbeği, seçili satır ise camgöbeği zemin üzerinde siyah gösterilir. Bulgular tablosu terminal genişliğine göre sütunlarını yeniden hesaplar: geniş ekranda uzun port ve etiketler tam görünür, dar ekranda önce Etiketler ardından MAC sütunu gizlenir; hiçbir sütun diğerinin üzerine taşmaz.

## İlk kullanım

1. **Betik** sekmesinde `L` ile bir **ağ arayüzü** adresi seçin veya IPv4 adresi girin. `Enter` ile alt ağ önerisini kontrol edin. Arayüz önce eşleşen yerel arabirimin maskesini kullanır. Rota bilgisi kapalıyken eşleşme bulamazsa özel adresler için `/24`, diğer adresler için `/32` önerir.
2. Tek cihaz için `/32` kullanın. Alt ağı CIDR biçiminde veya `255.255.255.0` gibi bir maskeyle belirtebilirsiniz. **Ctrl+F** veya **Filtrele** düğmesi açık rapordaki satırları süzer; **Ctrl+L** veya **Temizle** düğmesi alanları temizler. İki alanı da boş bırakırsanız tüm satırları görürsünüz.
3. `P` ile yalnızca yetkili olduğunuz, doğrudan bağlı özel IPv4 ağlarında ping kontrolü başlatın. Desteklenen aralık `/24` ile `/32` arasındadır. `Esc` işlemi iptal eder ve önceki sonuçları korur.
4. `T` ile aynı hedefte betiğin ağ taramasını başlatın. `Z` düşük trafik modunu açar veya kapatır; düşük trafik modundayken ARP-only keşif, düşük hızlı SYN/rastgele sıralı tarama, düşük eşzamanlı HTTPX ve agresif ayar tavanları devreye girer. Tarama bitince CSV raporu **Bulgular** sekmesinde açılır; `Esc` işlemi iptal eder.
5. `X` ile derin tarama yapın. **Betik** sekmesinde girmiş olduğunuz hedef kullanılır: tek IP (`192.168.1.50` veya `/32`) ya da CIDR alt ağı (`192.168.2.0/24`). `A` panelinde seçtiğiniz motor ve port modu geçerlidir: `rustscan`/`naabu` önce açık portları çıkarır, Nmap bu portlarda servis/sürüm ve seçilen **Nmap NSE profiline** göre HTTP/TLS/banner/SSH betiklerini çalıştırır; `nmap` seçiliyse doğrudan Nmap kullanılır; `auto` Naabu → RustScan → Nmap zincirini izler. **Bulgular** veya **Fark** sekmesinde bir satır seçiliyse önce o kaydın IP'si kullanılır. Nmap aşaması bittikten sonra aynı oturumun açık web portları HTTPX’e verilir ve yanıtlar cihazın `web_services` kayıtlarına eklenir; HTTPX istihbaratı `A` panelinden kapatılabilir. `A → İşletim sistemi tespiti` açıksa Nmap aynı aşamada aktif OS tahmini de üretir. Düşük Trafik Modu bu derin taramayı değiştirmez. İşlem bitince sonuçlar normal tarama gibi **Bulgular** listesinde görünür ve merkezi rapor klasörüne CSV olarak kaydedilir; bir satırı **Enter** ile açtığınızda servis/sürüm, işletim sistemi tahmini, HTTPX web servisleri (URL, port, durum kodu, başlık, teknoloji, TLS CN), web başlığı, TLS CN, NSE bulguları ve betik çıktıları bölümlü gösterilir. **F4** ile ayrıca CSV/JSON/HTML dışa aktarılabilir; büyük alt ağlarda tarama uzun sürebilir.
6. `A` ile **Tarama ayarları** panelini açın. `←→` veya `Enter` ile motoru ve **Port modunu** seçin; alt bölümler seçilen motora göre değişir. `Özel liste` seçildiğinde portları `22,80,443` veya `8000-8100` biçiminde yazabilir, Naabu/RustScan/Nmap/HTTPX değerlerini düzenleyebilirsiniz. **İşletim sistemi tespiti** ve **Nmap NSE profili** `X` etiketiyle yalnızca derin taramada geçerlidir. `^R` varsayılanlara döndürür, `Esc` geçerli ayarları kaydedip kapatır.

**Ping yanıtı gelmemesi cihazın kapalı olduğunu göstermez.** Ping yalnızca erişilebilirliği kontrol eder. MAC adresi, üretici ve açık port bilgilerini görmek için bu verileri içeren bir raporu `O` ile açın.

## Sekmeler ve kısayollar

| Sekme | Kullanım |
| --- | --- |
| `F1` / `K` · Betik | IP ve maske seçin, raporu filtreleyin, ping kontrolü yapın veya `T` ile ağ taramasını başlatın. `Z` düşük trafik modunu değiştirir, `X` derin tarama yapar. |
| `F2` / `E` · Bulgular | Bir cihazı seçip `Enter` ile rapordaki ayrıntılarını açın. `D` ile altyapı özetini, `X` ile seçili cihazın derin taramasını görün. |
| `F3` / `F` · Fark | `B` ile önceki raporu seçin ve cihazları IP adresine göre karşılaştırın. `X` seçili farkın IP'sini derin tarar. |
| `F4` / `R` · Çıktı | Sağ ve sol oklarla CSV, JSON veya HTML seçin. `Tab` ile hedef klasöre geçin ve `Enter` ile kaydedin. |

- `S` son betik raporunu, `G` rapor geçmişini, `O` dosya seçiciyi açar.
- `T` ağ taramasını başlatır; `Z` düşük trafik modunu açar/kapatır; `X` derin taramayı başlatır.
- `A` tarama ayarlarını açar: motor seçimi, portlar, hız, zaman aşımı, retry, ulimit, batch, Nmap zamanlaması, HTTPX seçenekleri ve yalnızca derin tarama için işletim sistemi tespiti.
- `L` yerel **ağ arayüzü** adreslerini listeler; `Ctrl+F` kapsamı uygular, `Ctrl+L` IP filtresini temizler.
- `M` yerel `mac-vendor.txt` dosyasından üretici arar. `U` onayınızla IEEE üretici listesini indirip doğruladıktan sonra bu dosyayı değiştirir.
- `Y` GitHub güncelleme kontrolünü açar. Kontrol ve yükleme ayrı ayrı onay ister.
- `N` kayıt bildirimini, `I` işlem durumu gösterimini açıp kapatır.
- `Tab` odağı değiştirir, `Ctrl+U` etkin alanı temizler, `Esc` geri döner, `Q` uygulamayı kapatır.

CSV ve JSON çıktılarını yeniden açabilirsiniz. HTML çıktısını tarayıcıda görüntüleyebilirsiniz. Otomatik CSV raporları ve **F4** dışa aktarımları varsayılan olarak `~/Documents/host_avcisi` klasörüne kaydedilir. Uygulama klasörü ilk kayıtta oluşturur. `sudo` ile çalıştırıldığında da işlemi başlatan kullanıcının Belgeler klasörü kullanılır. **F4** ile farklı bir hedef seçebilirsiniz.

### Derin raporları yeniden açma

Yeni derin raporlarda servis sürümleri ve betik çıktıları cihazla birlikte saklanır. CSV’de dokuz temel sütunun ardından `DEEP_JSON` gelir. JSON’da her cihazın ayrıntıları `deep_host` alanındadır. Bu dosyaları yeniden açıp **Enter** ile ayrıntılara bakabilirsiniz.

### Port kapsamı

Normal ve derin raporlar, tarama sırasında seçilen profil ile motora verilen TCP port listesini saklar. **Bulgular** sekmesinde profil ve benzersiz port sayısı görünür. **Enter** ile cihaz ayrıntılarındaki **Tarama kapsamı** bölümünden portları ve aralıkları görebilirsiniz. Filtreleme ve **F4** ile dışa aktarma sırasında ilk raporun kapsamı korunur.

CSV dosyalarının son iki sütunu `PORT_MODE` ve `TCP_SCOPE` olur. Boş sonuçlarda yalnızca bu iki alanı dolu bir satır bulunur. JSON'da aynı bilgiler `tcp_scope.mode` ve `tcp_scope.ports` alanlarında, HTML'de raporun başında yer alır. Kapsam, her cihazda her kontrolün tamamlandığını garanti etmez. Açık görülen portlar cihaz bazında ayrıca saklanır.

Otomatik kayıt başarısız olursa arayüz sonuçları açık tutar. Uygulamayı kapatmadan önce **F4** ile yazılabilir bir klasöre CSV veya JSON kaydedin.

### HTML raporunda cihaz ayrıntıları

**F4 → HTML** ile kaydettiğiniz dosyayı tarayıcıda açın. Bir satıra tıklayın veya `Tab` ile seçip `Enter` tuşuna basın. Aynı satırı tekrar seçerek kapatabilirsiniz. Birkaç cihazı aynı anda açık tutabilirsiniz.

- Özet satırında ilk altı açık port gösterilir. Kalan portların sayısı `+N` ile belirtilir. Açılan bölümde tüm portlar, servisler, cihaz bilgileri, etiketler ve web/TLS bilgileri bulunur.
- Derin rapora kaydedilmiş sürümler ve betik çıktıları da görüntülenir. Ping raporunda her adres için sonuç açıklaması açılır.
- Dar ekranlarda alanlar alt alta yerleşir. Rapor tek dosyada, çevrimdışı çalışır. Paylaşmadan önce betik çıktılarındaki kurum içi bilgileri kontrol edin.

## Kullanım örnekleri

### Terminalden başlatma

Proje dizininde aşağıdaki komutlardan birini kullanın. İlk ikisi aynı ekranı açar. Son ikisi mevcut bir raporla başlar.

```bash
./hostavcisi
./host_avcisi.sh --ui
./hostavcisi "$HOME/Documents/host_avcisi/rapor.csv"
./host_avcisi.sh --ui "$HOME/Documents/host_avcisi/rapor.json"
```

### Tek cihazı veya bir alt ağı raporda bulma

**O** ile bir rapor açın. **F1** sekmesinde aşağıdaki değerlerden birini girip **Filtrele** seçeneğini kullanın. Filtre yalnızca açık raporu okur.

| IPv4 adresi veya CIDR | Alt ağ / maske | Görünen kayıtlar |
| --- | --- | --- |
| `10.252.10.0` | Otomatik `24` (eşleşen arayüz yoksa) | `10.252.10.0/24` içindeki kayıtlar |
| `192.0.2.15/32` | Boş | Yalnızca 192.0.2.15 |
| `192.0.2.15/24` | Boş | 192.0.2.0/24 içindeki kayıtlar |
| `192.0.2.15` | `255.255.255.0` | Aynı /24 içindeki kayıtlar |
| Boş | Boş | Tüm kayıtlar |

Özel bir IPv4 adresi `.0` ile bittiğinde boş maske alanı yazarken doldurulur. Birden fazla arayüz eşleşirse en uzun ön ek seçilir. Eşleşme yoksa yalnızca rota bilgisi kapalıyken `/24` önerilir. `/24`’ten geniş bir yerel ağ varsa öneri için `Enter` gerekir. `Tab` ile maske alanına geçip önerinin üzerine yazabilir veya IP’ye doğrudan `/23` ya da `/32` ekleyebilirsiniz.

### Bir ProLiant sunucusunun kaydını inceleme

Örneğin aşağıdaki içeriği UTF-8 olarak `ornek.csv` adıyla kaydedin. Adresler ve cihaz bilgileri temsilidir.

```csv
IP;MAC;VENDOR;OPEN_PORTS;CF;TITLE;SSL/TLS;LABELS;TECH
192.0.2.15 (sunucu-01);02:00:00:00:00:15;HPE;443;;ProLiant DL380 - iLO;sunucu-01.example;🏗️ Enterprise,🛠️ iLO;HPE iLO
192.0.2.20 (depo-01);02:00:00:00:00:20;Ornek NAS;443;;Depolama;depo-01.example;🗃️ Storage;nginx, PHP
```

```bash
./hostavcisi ornek.csv
```

**F2** ile `sunucu-01` satırını seçip **Enter** tuşuna basın. Bu örnekte model bilgisi başlıkta, yönetim arabirimi ise etiketlerde görünür. Gerçek raporda yalnızca HPE üretici adı veya iLO etiketi varsa kesin modeli doğrulamak için kurumun donanım kaydına bakın.

### İki raporu karşılaştırma

1. Örnekteki dosyayı `yeni.csv` adıyla kopyalayın. Kopyadaki `depo-01` satırını silin ve `sunucu-01` başlığını değiştirin.
2. `./hostavcisi yeni.csv` komutuyla güncel raporu açın. **F3 → B** ile önceki rapor olarak `ornek.csv` dosyasını seçin.
3. Sunucu için **Değişti**, depolama cihazı için **Doğrulanamadı** görünür. Önceki raporla eşleşmeyen yeni kayıtlar **Eklendi** olarak işaretlenir.

**D → Altyapı özeti** ve HTML raporu, **Tarama bütünlüğü** altında başlangıç kapsamını, durumu, doğrulanan cihaz sayısını, zaman aşımını ve diğer doğrulanamayan adresleri gösterir. CSV ve JSON da aynı bilgileri saklar. **Tamamlandı** işlemin sona erdiğini belirtir. Her IP’den yanıt alındığı anlamına gelmez. Açıkça bildirilen eksik sonuçlarda **Kısmi**, durum bilgisi bulunmayan eski raporlarda **Bilinmiyor** görünür. İptal edilen veya başarısız olan işlemler önceki raporun üzerine yazılmaz.

**Fark** ekranında IP güncel raporun hedefi veya kayıtlı filtresi dışındaysa **Kapsam dışı**, açıkça zaman aşımına uğradıysa **Zaman aşımı** görünür. Güncel raporda kaydı yoksa ve kapsam dışında olduğu bilinmiyorsa **Doğrulanamadı** görünür. Bu durumda cihazın ayrıldığı veya portlarının kapandığı varsayılmaz. Önceki rapor seçiliyken **D** özetindeki **Fark · kaydı olmayan** yalnızca karşılaştırmada fark edilen eksik IP’leri sayar. Bu sayı tek başına bir rapordan hesaplanamaz.

**Fark** ekranı her iki raporda da tek bir IP’ye ait olan geçerli MAC adreslerini önce eşleştirir. DHCP aynı cihaza yeni adres verdiğinde **IP değişti** satırında örneğin `192.0.2.10 → 192.0.2.20` görünür. **Enter** ile adreslerin yanında servis ve port değişikliklerini de inceleyebilirsiniz.

- MAC eksikse eşleştirme aynı IP üzerinden yapılır. MAC olmadan farklı IP’lerin aynı cihaza ait olduğu varsayılmaz.
- Aynı IP’de iki farklı geçerli MAC varsa ve ayrı bir MAC eşleşmesi bulunamazsa **Cihaz değişti** görünür. İki cihazın portları karşılaştırılmaz.
- Bir MAC birden fazla IP’de görülürse **Kimlik belirsiz** olarak işaretlenir. Bu adreslerin geçmişleri birleştirilmez. Sıfır, yayın ve çoklu yayın MAC adresleri kimlik olarak kullanılmaz.

**Fark** ekranında aynı cihazın iki rapordaki portları karşılaştırılır. Örneğin önceki raporda 443 açıkken son rapor yalnızca 80'i kapsıyorsa **Şimdi kapsam dışı 443** görünür. 443 seçili olduğu halde açık portlar arasında yoksa **Şimdi açık görülmedi 443** görünür. Bu sonuç tek başına portun kapandığını kanıtlamaz. Eski raporda seçim bilgisi yoksa **Kapsam bilinmiyor** yazılır. **Enter** ile iki listenin ayrıntılarını inceleyebilirsiniz.

İki derin raporda aynı port ve protokol için kayıtlı servis sürümleri de karşılaştırılır. Örneğin `22/tcp` sürümü `9.5` iken `9.6` olmuşsa açık portlar aynı kalsa bile **Değişti** görünür. **Enter** ile tüm sürüm farklarını inceleyebilirsiniz. Raporlardan birinde derin kayıt yoksa karşılaştırma cihaz özetiyle sınırlı kalır.

### MAC bilgisi eksik olduğunda kimlik önerileri

**F3 → Fark** ekranında **Olası IP değişikliği** satırını seçin. **Enter** önceki IP adaylarını, güven seviyesini ve gerekçeleri gösterir. Eski IP’nin doğrulanamayan kaydı ayrı kalır. Bu öneriler yalnızca yerel raporları kullanır ve ek ağ trafiği oluşturmaz.

**A → Ağ ve raporlama** altında **Alternatif kimlik eşleme**, **Adayları göster** ve **Gerekçeleri raporla** varsayılan olarak açıktır. Ekran ve dışa aktarma tercihleri bağımsızdır. Cihaz geçmişi açıkken otomatik raporlar aynı kapsamdaki son uygun raporla karşılaştırılır. **B** ile önceki raporu kendiniz de seçebilirsiniz.

- Eşleştirme, en az bir tarafta MAC bilgisi eksikken aynı hostname veya destekleyici bilgilerle birlikte aynı TLS adını arar. Ortak joker sertifikalar, benzer portlar veya işletim sistemi tek başına yeterli değildir.
- **Yüksek**, **Orta** ve **Düşük** seviyeleri gözlemlerin uyumunu anlatır. Benzersiz hostname tek başına düşük güven verir. Destekleyici bilgiler arasında işletim sistemi tahmini, servis sürümleri, HTTP başlığı, teknolojiler ve açık portlar bulunur. Seviyeler istatistiksel olasılık belirtmez.
- **Belirsiz** birden fazla olası eşleşmeyi, **Çelişkili** ise uyuşmayan bilgileri belirtir. Bu adaylar birleştirilemez.

**F3 → J** ile tek aday ve çakışmayan iki geçmiş için karar verebilirsiniz. İlk seçenek **Ayrı tut** olur. **Birleştir ve hatır** seçerseniz onay yerel kimlik veritabanına kaydedilir. Mevcut rapor dosyaları değişmez. **F4** ile onaylanmış görünümü ayrıca kaydedebilirsiniz.

### Çalışma ortamları ve kalıcı onaylar

1. **A → Ağ ve raporlama → Çalışma ortamı** alanına her kurum veya VPN için farklı bir ad girin. **Ctrl+U** alanı temizler. **Esc** ayarları kaydeder. Uygulama VPN değişimini otomatik algılamaz. Tarama öncesinde ana ekrandaki ortam adını kontrol edin.
2. **Cihaz geçmişi takibi**, **Onayları kalıcı sakla** ve **Onayları hatırla** varsayılan olarak açıktır. Saklamayı kapatmak yeni onayları oturumla sınırlar. Hatırlamayı kapatmak kayıtlı onayların yeni taramalarda kullanılmasını durdurur.
3. **Onay süresi** varsayılan olarak 90 gündür. 1–3650 gün seçebilir veya **Süresiz hatırla** seçeneğini açabilirsiniz. Değişiklikler yeni ve yenilenen onaylara uygulanır. Tarama yapmak süreyi uzatmaz.
4. Ana menüde **C → Cihaz kimlikleri** ile etkin ortamın kayıtlarını açın. **Enter** ayrıntıları gösterir. **Y** süreyi yeniler, **D** onayı siler. İki işlem de onay ister. Silmek eski raporları değiştirmez.

Hatırlama aynı çalışma ortamı, hedef ağ, port kümesi ve tarama türündeki yeni raporlarda uygulanır. Daha önce onayladığınız kimlik doğrulanırsa IP değişse bile geçmiş sürdürülür. Kimlik kaynağı cihaz ayrıntılarında ve CSV, JSON, HTML raporlarında gösterilir. IP adresi tek başına kayıtlı onayı kullanmaya yetmez.

**Yeniden onay gerekli** uyarısında **F3 → Enter** ile gerekçeye bakın. **J** ile önceki ve güncel bilgileri inceleyip yeniden karar verin. Birden fazla eşleşme, farklı geçerli MAC adresleri veya eksik rapor varsa birleştirme engellenir. Süreyi yenilemek kimlik çelişkisini kaldırmaz.

Kayıtlar ayar dosyasının yanında, varsayılan olarak `~/.config/host-avcisi/identity.db` içinde tutulur. SQLite dosyası kullanıcıya özeldir ve şifrelenmez. Ortam adları raporlara da yazılır. Eski raporlar **Varsayılan** ortamına aittir. **S** ve **G** etkin ortamın raporlarını listeler. **O** ile farklı bir raporu açabilirsiniz. Farklı ortamlardaki raporlar karşılaştırılmaz. Önceki sürümde oturumda verilen onaylar geriye dönük olarak kaydedilmez.

### Cihaz geçmişi

**A → Ağ ve raporlama** bölümünde **Cihaz geçmişi takibi** varsayılan olarak açıktır. **Ardışık kayıp eşiği** 3 tarama, **Süre eşiği** 24 saattir. Sayıyı 1–1000, süreyi 0–87600 saat arasında değiştirebilirsiniz. Süreyi 0 yaparsanız yalnızca tarama sayısı belirleyici olur.

- **Muhtemelen ayrıldı** için iki koşul birlikte aranır. Örneğin son görülmesinden 24 saat geçen bir IP, karşılaştırılabilir son üç tam taramada yoksa bu durumu alır. Üç tarama bir saat içinde yapıldıysa süre koşulu henüz sağlanmamıştır. Süre, son raporun alındığı an üzerinden hesaplanır.
- **Geri döndü** en az bir geçerli kayıptan sonra cihazın tekrar görüldüğü ilk raporda gösterilir. Kayıp sayacı sıfırlanır. Cihaz yeni bir IP ile dönerse **IP değişti** önceliklidir.
- **IP değişti** durumunda ilk görülme zamanı ve toplam görülme sayısı korunur. Cihaz ayrıntılarındaki **IP geçmişi** her adresin ilk gözlendiği tarihi gösterir. Eski adres başka bir cihaza verilmiş olsa bile, eski MAC daha sonra farklı bir adreste gözlenirse geçmişi sürdürülebilir.
- **F3 → Fark** geçmişteki bu olayları ayrıca önceki raporu seçmeden de gösterir. **Enter** ile ilk ve son görülme, toplam görülme ve ardışık kayıp sayılarını inceleyebilirsiniz. **D** özetinde durumların sayıları yer alır. Geçmişte kalan IP’ler güncel cihaz ve açık port toplamlarına eklenmez.

Geçmiş, aynı klasördeki otomatik betik CSV raporlarına dayanır. Hedef ağ, TCP port kümesi ve tarama türü aynı olmalıdır. Derin taramada kaydedilen hız profili ve süre sınırı da eşleşmelidir. Kısmi taramalar ve zaman aşımları kayıp sayacını artırmaz. Kapsamı bilinmeyen raporlar, daraltılmış dışa aktarımlar ve ping sonuçları geçmiş oluşturmaz. Eski raporlarda düşük trafik bilgisi yoksa normal tarama kabul edilir.

Adres değişikliğinde CSV’de `PREVIOUS_IP`, JSON cihaz kaydında `previous_ip`, HTML’de **IP değişiklikleri** görünür. CSV ve JSON raporları geçmişte kalan IP’leri, bilinen MAC bilgilerini, tarihleri, sayaçları ve uygulanan eşikleri de içerir. HTML raporu bunları **Cihaz geçmişi** bölümünde özetler. Arayüz, raporu açarken geçerli eşiklerinizi uygular. **Cihaz geçmişi takibi** kapatıldığında yeni raporlara geçmiş eklenmez ve takip kapalıyken alınan otomatik raporlar sonraki hesaplara katılmaz. Önceden kaydedilen dosyalar değişmez.

### MAC üreticisini sorgulama

Arayüzde **M** ile veya terminalde aşağıdaki komutlardan biriyle aynı yerel listeyi sorgulayabilirsiniz. İlk komut üretici ön ekini, ikincisi tam MAC adresini kullanır.

```bash
./host_avcisi.sh --vendor 28:6F:B9
./host_avcisi.sh --vendor 28:6F:B9:00:00:01
```

Listeyi yenilemek için arayüzde **U** ile onay verin veya aşağıdaki komutu kullanın. Güncelleme proje klasöründeki `mac-vendor.txt` dosyasının üzerine yazar.

```bash
./host_avcisi.sh --update-oui
```

## Seçenekler

| Komut veya seçenek | Arayüzdeki karşılığı |
| --- | --- |
| `hostavcisi [rapor]` veya `host_avcisi.sh --ui [rapor]` | Arayüzü açar. Çalışırken **O** ile başka bir CSV veya JSON seçebilirsiniz. |
| `hostavcisi --version` | Sağ üstteki sürüm bilgisi |
| `host_avcisi.sh --vendor` | **M** ile MAC veya OUI sorgusu |
| `host_avcisi.sh --update-oui` | **U** ile IEEE üretici listesini yenileme |
| `--deep <ip\|cidr>` | **X** ile derin tarama. Betik sekmesinde IP/CIDR, Bulgular/Fark sekmesinde seçili kayıt kullanılır; seçilen motor açık portları bulur, Nmap servis/sürüm ve betikleri çalıştırır. `--deep-json` yapılandırılmış akışta aynı oturumun açık web portları HTTPX’e verilir. `--os-detect` Nmap `-O --osscan-guess` ekler. |
| `--stealth` | **Z** ile açılıp kapanan Düşük Trafik Modu. Açıkken **T** ile başlatılan ağ taramasına düşük gürültülü profil eklenir; `A` ayarları tavanlanır. |
| `--engine <auto\|naabu\|rustscan\|nmap>` | **A** panelindeki **Motor** alanı. Seçilen motor `T` ağ taramasında ve `X` derin taramasının port keşif aşamasında kullanılır. |
| `--port-mode <default\|top100\|well_known\|custom>` | **A → Port modu**. `default` 38, `top100` 100, `well_known` 1089 port; `custom` özel liste ister. |
| `--ports <liste>` | **A → Portlar** (yalnızca `Özel liste` modunda görünür). Örnek `22,80,443` veya `8000-8100`; eski CLI kullanımında `custom` modunu seçer. |
| `--rate <num>` | **A → Naabu hızı**. Naabu port keşfinde (ve `auto` zincirinde), derin taramanın Naabu ön taramasında da geçerlidir. |
| `--naabu-timeout`, `--naabu-retries`, `--naabu-hard-timeout` | **A → Naabu** bölümü. |
| `--httpx-timeout`, `--httpx-threads`, `--httpx-rate-limit`, `--httpx-follow-redirects` | **A → HTTPX / Web istihbaratı** bölümü. |
| `--no-intel` | **A → HTTPX istihbaratı** anahtarını kapatma. Normal taramada ve derin taramada HTTPX’i atlar. |
| `--rustscan-timeout`, `--rustscan-ulimit`, `--rustscan-batch-size`, `--rustscan-scan-order` | **A → RustScan** bölümü. |
| `--nmap-timing`, `--nmap-min-rate` | **A → Nmap** bölümü. |
| `--os-detect` | **A → İşletim sistemi tespiti**. Yalnızca derin taramada Nmap `-O --osscan-guess` çalıştırır; varsayılan kapalıdır. |
| `--nse-profile <standard\|discovery\|vuln\|auth\|full>` | **A → Nmap NSE profili**. Yalnızca derin taramada Nmap `--script` listesine kategori ekler; varsayılan `standard` mevcut altı betiği kullanır. |
| `--speed-profile <balanced\|aggressive\|low_trace>` | **A → Tarama hız profili**. Yalnızca derin Nmap aşamasının retry ve hız değerlerini belirler. |
| `--timeout-limits` | **A → Zaman aşımı sınırı**. Yalnızca derin taramada script/host üst süre sınırlarını açar; varsayılan kapalıdır. |
| `--warm-arp` | **A → ARP önbelleği ısıt** anahtarı; Düşük Trafik Modundaki **T** taramasında otomatik açılır. |
| `--save` | Bash sonuçlarını CSV olarak kaydeder. **T** ile başlatılan ağ taraması bu seçeneği otomatik kullanır; ayrıca **F4** ile CSV, JSON veya HTML seçebilirsiniz. |
| `--no-progress` | Betiğin ilerleme göstergesini kapatır. Arayüzün kendi işlem durumu ayarı **I** tuşundadır. |

### Hangi motoru seçmeliyim?

**A → Motor** satırında `←` ve `→` ile seçim yaparken hemen altındaki **T** ve **X** açıklamaları değişir.

| Motor | T · Ağ taraması | X · Derin tarama |
| --- | --- | --- |
| `auto` | Naabu → RustScan → Nmap sırasıyla kurulu ilk motoru seçer. | Port keşfinde aynı sırayı izler. Servis incelemesi için Nmap gerekir. |
| `naabu` | Cihaz listesiyle çalışmak ve tarama hızını ayarlamak için uygundur. | Naabu açık portları bulur. Nmap bu portlarda servis ve sürüm bilgisi toplar. |
| `rustscan` | Aynı anda denenen port sayısını grup boyutuyla ayarlayabilirsiniz. | RustScan açık portları bulur. Nmap bu portlarda servis ve sürüm bilgisi toplar. |
| `nmap` | Cihaz ve TCP portu keşfini tek araçla yapar. | Seçili port profilini doğrudan Nmap inceler. |

`auto` hedef sayısına veya ölçülen hıza göre karar vermez. Normal taramada Nmap kuruluysa başka bir port motoru seçtiğinizde de cihaz keşfinde kullanılabilir.

**HTTPX** normal taramada ve arayüzdeki derin taramada (`X`, `--deep-json`) isteğe bağlıdır; `A → HTTPX istihbaratı` kapatılınca iki taramada da atlanır. Derin taramada Nmap aşaması bittikten sonra yalnızca bu oturumun XML’inde açık görülen web portları ve Nmap’in HTTP/HTTPS/SSL olarak tanımladığı TCP portları HTTPX’e verilir. Önceki raporlardaki HTTPX kayıtları okunmaz; her çalıştırma güncel veriyi toplar. **Bulgular → Enter** ve HTML raporu her web yanıtını URL, port, HTTP durum kodu, başlık, sertifika adı (CN) ve teknolojilerle ayrı gösterir. Eksik durum kodu ekranda `—` görünür. CSV’de `HTTP_STATUS` port bazında özeti, `WEB_JSON` tüm web kayıtlarını içerir. JSON’da bu liste `web_services` alanındadır.

**Nmap** derin taramada açık portları ve diğer durumları ayrı tutar. CSV’deki `DEEP_JSON` ve JSON’daki `deep_host` içinde `other_ports` tekil durumları, `extra_ports` toplu sonuçları ve bildirilen nedenleri saklar. Bir toplamdan tek tek port numarası çıkarılmaz. Yalnızca belirsiz sonuçları olan isimsiz ve MAC adresi bulunmayan hedefler cihaz sayısına eklenmez. Bu adresler **D** özetinde, HTML raporunda, CSV’de `NMAP_UNCONFIRMED_JSON` ve JSON’da `unconfirmed_hosts` alanında bulunur.

**İşletim sistemi** ayrıntılarında ve HTML raporunda her tahmin için mevcut aile, üretici, cihaz türü, nesil ve güven yüzdesi gösterilir. Yüzde, Nmap’in parmak izi eşleşme puanıdır. CSV’de birincil tahmin `OS_NAME`, `OS_ACCURACY`, `OS_FAMILY`, `OS_VENDOR`, `OS_TYPE` ve `OS_GEN` sütunlarına yazılır. Alternatifler dahil tüm tahminler CSV’de `DEEP_JSON` içinde, JSON’da `deep_host.os` altında saklanır.

**Fark** ekranı yalnızca iki raporda da işletim sistemi tahmini varsa karşılaştırma yapar. HTTP durum kodları aynı IP, port ve URL için iki raporda da mevcutsa karşılaştırılır. **Enter** ile değişen adresleri ve kodları görebilirsiniz. HTTPX teknoloji bilgileri hem normal hem derin raporlarda olası cihaz rollerine katkıda bulunur.

**Nmap NSE profili** yalnızca derin taramada (`X`, `--deep-json` veya düz `--deep`) kullanılır; varsayılan `standard` profili mevcut altı betiği (`http-title,http-headers,http-server-header,ssl-cert,banner,ssh-hostkey`) aynen çalıştırır. Diğer profiller bu listeye Nmap NSE kategorileri ekler:

| Profil | Nmap `--script` değeri |
| --- | --- |
| `standard` | mevcut 6 betik |
| `discovery` | mevcut 6 + `discovery` |
| `vuln` | mevcut 6 + `vuln` |
| `auth` | mevcut 6 + `auth` |
| `full` | mevcut 6 + `discovery` + `vuln` + `auth` |

`discovery`, `vuln`, `auth` ve `full` Nmap’in ilgili kategorilerindeki tüm betikleri çalıştırabilir; bu kategoriler yavaş, daha gürültülü veya intrusive betikler içerebilir. Bu nedenle varsayılan `standard` korunur ve bu profiller isteğe bağlıdır. Seçim yalnızca derin taramayı etkiler; normal `T` ağ taraması ve Düşük Trafik Modu (`Z`) değişmez. Profil `A → Nmap NSE profili` üzerinden seçilebilir, `~/.config/host-avcisi/settings.json` dosyasında saklanır ve `--nse-profile standard|discovery|vuln|auth|full` ile de verilebilir.

NSE çıktıları cihaz detayında **BETİK ÇIKTILARI** bölümünde ham olarak görünür. `VULNERABLE`, `State: VULNERABLE` veya `State: LIKELY VULNERABLE` bildiren port/host script’leri ayrıca **NSE BULGULARI** bölümünde kısa özetle listelenir. `NOT VULNERABLE` satırları ve temel altı web/TLS/banner/SSH script’i bu özet bölümüne alınmaz. Bu özet Nmap’in bildirdiği sonucu sunar; kesinlik için ham betik çıktısı da korunur. NSE çıktıları `deep_host.scripts` içinde CSV/JSON/HTML raporlarına yansır.

**Tarama hız profili** yalnızca derin taramadaki Nmap aşamasını etkiler; normal `T` ve Düşük Trafik Modu (`Z`) değişmez. Derin taramanın yavaşlığının başlıca nedeni NSE kategorilerinin çok sayıda script çalıştırması ve script’lerin kendi timeout’larıdır. Profiller bu süreyi sınırlar:

| Profil | Derin Nmap argümanları | Etkisi |
| --- | --- | --- |
| `balanced` — **Dengeli** (varsayılan) | Sizin `--nmap-timing`/`--nmap-min-rate` değerleriniz | Mevcut hız; süre sınırı yoksa tarama kesilmeden tamamlanır |
| `aggressive` — **Agresif** | `-T4 --min-rate 3000 --max-retries 1` | Daha hızlı; daha çok paket/gürültü, daha az tekrar |
| `low_trace` — **Düşük iz** | `-T2 --version-light --max-retries 1` (min-rate yok) | Daha az servis probe’u ve daha düşük tempo; daha yavaş olabilir |

`Agresif` ve `Düşük iz` profilleri derin taramada Nmap’in `-T` ve minimum hız alanlarını kendi değerleriyle değiştirir; bu iki alan `T` taramasında normal şekilde kullanılmaya devam eder. `Düşük iz` profilindeki `--version-light` daha az servis probe’u gönderir; versiyon tespiti ve buna bağlı NSE seçimi bir miktar azalabilir. Profil ayar panelinde saklanır ve `--speed-profile balanced|aggressive|low_trace` ile de verilebilir.

**Zaman aşımı sınırı** (`A → Zaman aşımı sınırı`) varsayılan olarak **kapalıdır**; bu durumda Nmap’e `--script-timeout` veya `--host-timeout` gönderilmez ve tarama işlem kendiliğinden bitene kadar sürer. Anahtar açıldığında seçili hız profiline göre `--script-timeout` tek bir script’in, `--host-timeout` bir host’un Nmap aşamasındaki toplam süresini sınırlar: `balanced`/`low_trace` için 60 sn ve 300 sn, `aggressive` için 20 sn ve 120 sn. Süre dolduğunda Nmap kısmi sonuç bırakabilir; veri kaybı olmaması için kapalı tutulabilir. `--timeout-limits` CLI bayrağıyla da açılabilir.

Arayüz, derin tarama başlarken seçilen hız profilini ve süre sınırının açık olup olmadığını ilerleme ekranında gösterir. CSV, JSON ve HTML raporları bu bilgiyi saklar. Eski raporlarda bulunmayan ayarlar için tahmin yapılmaz.

Nmap bir cihazı açıkça zaman aşımına uğramış olarak işaretlerse **D** özetinde kısmi sonuç olarak görünür. Diğer raporda doğrulanan aynı IP için **Fark** ekranı **Zaman aşımı** yazar ve eksik raporu belirtir. Bu durumda cihazın ağdan çıktığı veya portlarının kapandığı varsayılmaz. Hiç kaydı olmayan IP için zaman aşımı tespit edilemez.

Yalnızca aracın bildirdiği durumlar kaydedilir. Normal taramada Nmap açık port çıktısıyla sınırlıdır. Naabu veya RustScan ile ön tarama yapıldığında Nmap yalnızca kendisine aktarılan portları inceler. Raporda yer almayan bir portun kapalı olduğu sonucuna varılamaz.

### Derin taramada ayar sınırları

**A** panelinde her ayarın solundaki işaret, seçimin hangi taramalara uygulandığını gösterir.

| İşaret | Geçerli olduğu tarama | Ayarlar |
| --- | --- | --- |
| **PTX** | Ping, ağ taraması ve derin tarama | [Ağ ve rota bilgisi](#ağ-ve-rota-bilgisi) |
| **T+X** | Ağ taraması ve derin tarama | Cihaz geçmişi ve eşikleri, motor, port modu, özel port listesi; Naabu hız/timeout/retry/üst süre; RustScan süre/ulimit/batch/sıra; Nmap zamanlama/min hız (Dengeli profilde); HTTPX istihbaratı ve timeout/thread/hız limiti/yönlendirme |
| **X** | Yalnızca derin tarama | Tarama hız profili (`balanced`/`aggressive`/`low_trace`), zaman aşımı sınırı, Nmap NSE profili (varsayılan `standard`) ve işletim sistemi tespiti (Nmap `-O --osscan-guess`, varsayılan kapalı) |
| **T** | Yalnızca ağ taraması | ARP önbelleği ısıtma, Agresif ve Düşük iz profillerinde Nmap zamanlaması ve minimum hızı |

**X** ile başlatılan derin taramada motor seçimi port keşfi için geçerlidir. Naabu hız/timeout/retry ayarları ile Naabu üst süresi, RustScan ulimit/batch/sıra ayarları ile RustScan süresi yalnızca ilgili motorun ön tarama aşamasına uygulanır. Ardından Nmap servis ayrıntılarını toplar. Bu süreler Nmap aşamasını veya toplam çalışma süresini sınırlamaz. **Dengeli** profilde Nmap zamanlaması ve minimum hızı **T+X** olarak görünür. **Agresif** ve **Düşük iz** profillerinde bu alanlar **T** olarak görünür çünkü **X** kendi profil değerlerini kullanır.

HTTPX ayarları da iki taramada geçerlidir. `X` taramasında HTTPX, Nmap aşaması tamamlandıktan sonra aynı oturumun açık portları üzerinde çalışır. Arayüz `--deep-json` kullanır; düz CLI `--deep` insan çıktısı yalnızca Nmap’i gösterir. HTTPX kurulu değilse derin tarama Nmap bilgisiyle devam eder. Önceki raporlardan HTTPX kaydı aktarılmaz.

**İşletim sistemi tespiti** yalnızca `X` için Nmap `-O --osscan-guess` çalıştırır. Nmap’in root/raw-socket gereksinimi derin taramanın mevcut sudo akışıyla karşılanır. Sonuç yoksa cihaz detayında **Tespit edilemedi** görünür; eski veya OS tespiti kapalı raporlarda bu alan yoktur.

`Esc` ile kaydedilen ayarlar sonraki açılışta yüklenir. `auto` seçildiğinde birden fazla motorun ayarları görünür. **T** etiketli ARP ısıtma ayarını değiştirmek **X** taramasını etkilemez.

Ayar dosyası `~/.config/host-avcisi/settings.json` konumundadır. Mutlak bir `XDG_CONFIG_HOME` tanımlıysa uygulama bu dizinin altındaki `host-avcisi/settings.json` dosyasını kullanır. `Ctrl+R` ve ardından `Esc` varsayılanları kaydeder. Dosya okunamazsa arayüz uyarı gösterir ve varsayılanlarla açılır. Yazma başarısız olursa değişiklikler yalnızca açık oturumda geçerli olur. Hedef, sudo parolası ve düşük trafik modu bu dosyaya yazılmaz.

**G** ile açılan rapor geçmişi ve **S** ile açılan son rapor, varsayılan klasördeki otomatik CSV kayıtlarını kullanır. Yeni raporlar `~/Documents/host_avcisi` klasöründe tutulur. Geçmiş, eski kayıtları taşımadan `~/Desktop` klasöründen de okur. Masaüstü klasörü yoksa eski kayıtlar için ev dizinine bakar. Güncel `host-avcisi-betik-…csv` ve eski `host-avcisi-GG-AA-YYYY-SS-DD.csv` adlarını tanır. **F4** ile elle kaydettiğiniz dosyalar aynı klasörde olsalar bile geçmişe girmez. CSV ve JSON dosyalarını **O** ile, HTML raporlarını tarayıcıda açın.

`sudo` ile oluşturulan raporların ve güncellenen üretici dosyasının sahipliği işlemi başlatan kullanıcıya devredilir. Devir başarısız olursa uygulama hata bildirir. Tamamlanmış rapor yalnızca dosya sahibine açık kalır. Üretici listesi güncellenirken bu hata oluşursa önceki liste korunur.

Sahipliği `root` olarak kalmış bir raporu açmak için aşağıdaki örnekte dosya adını ilgili raporun adıyla değiştirin.

```bash
sudo chown "$USER" ~/Documents/host_avcisi/host-avcisi-08-03-2026-12-00.csv
```

## Örnek çıktı

Klasik Bash betiğinin tablo görünümü aşağıdadır. Yeni terminal arayüzünün [başlangıç ekranı](#terminal-görünümü) yukarıda yer alır.

![Klasik Host Avcısı betiğinin terminal çıktısı](assets/ui_screenshot.png)

## Geliştirme ve test

Yerel adresleri listelemek için Linux’ta `ip` (`iproute2`), macOS’ta `ifconfig` kullanılır. Erişilebilirlik kontrolü için `ping`, ağ ve derin tarama için `nmap` (tercihen `naabu`, `rustscan` ve `httpx` ile), üretici listesini güncellemek için `curl` gerekir. Test paketi gerçek ağ taraması veya sudo çağrısı yapmaz: `tests/test_scans.py` süreç/iptal/sudo aktarımını, `tests/test_stealth_script.py` düşük trafik modu bayraklarını, `tests/test_deep.py` XML ayrıştırma, OS eşleşmeleri, NSE bulguları ve fark karşılaştırmasını, `tests/test_deep_engine.py` motor ayarlarının/OS bayrağının aktarımını, NSE profillerinin Nmap `--script` listesine dönüşmesini, hız profillerinin derin Nmap timeout/retry/hız argümanlarını ve derin HTTPX’in aynı oturumun portlarıyla çalışmasını, `tests/test_options.py` motor ayarları, port modları, NSE/hız profilleri ve ayar paneli etiketlerini, `tests/test_report_details.py` derin HTTPX servislerinin CSV/JSON/HTML’de korunmasını, `tests/test_integration.py` emoji etiketleri ve `TECH` aktarımını, `tests/test_scan_ui.py` ve `tests/test_terminal.py` arayüz/rapor akışlarını sahte araçlar/PTY ile doğrular. `tests/test_preferences.py` ayarların yeniden yüklenmesini, eski ayar dosyalarını ve başarısız kayıtları denetler. Aşağıdaki komutlar güncel test sayısını ve sonuçları gösterir.

```bash
./hostavcisi --version
python3 -m unittest discover -s tests
bash -n host_avcisi.sh
bash tests/test_host_avcisi.sh </dev/null
```

## Katkıda bulunma

Hata bildirimlerini ve önerilerinizi [GitHub Issues](https://github.com/goktugorgn/host-avcisi/issues) üzerinden paylaşabilirsiniz. Görüntüleme sorunlarında işletim sistemini, terminal boyutunu ve Host Avcısı sürümünü belirtin. Ekran görüntülerinden gerçek cihaz adlarını ve adreslerini kaldırın.

[MIT lisansı](LICENSE) · [Göktuğ Örgün](https://github.com/goktugorgn)

## Sürüm geçmişi

### 3.9.29 sürümündeki değişiklikler

- CSV, JSON ve HTML raporları artık tarama kimliğini, başlangıç zamanını, modu, seçilen ve çalışan motoru, motor geçişlerini ve tarama anındaki ayarları saklar.
- **F2 → H** ile tarama ayrıntılarını açabilir, **F3 → H** ile önceki ve güncel raporun ayarlarını karşılaştırabilirsiniz.
- Eski raporlarda eksik bilgiler **Bilinmiyor** olarak görünür. Filtreleme ve yeniden dışa aktarma mevcut tarama kimliğini korur.

### 3.9.28 sürümündeki değişiklikler

- Ağ sağlığı ve devam onayı CSV, JSON ve HTML raporlarına eklendi. Bulgular, Fark, Çıktı ve altyapı özeti ekranları da kontrol sonucunu gösterir.
- Rota tutarsızlığına rağmen sürdürülen taramalar kısmi sayılır. Görülmeyen cihazların kayıp sayacı artmaz. Tarama sonundaki mesaj raporun bütünlük durumunu yansıtır.
- Bulgular listesinde üretici ve cihaz adı birlikte gösterilir. Portlar aynı kaldığında Fark ekranı değişen cihaz bilgisini gösterir.
- Derin tarama ayrıntılarındaki sabit komut açıklaması kaldırıldı.

### 3.9.27 sürümündeki değişiklikler

- Terminal arayüzünde ağ ve rota bilgisi açıkken ping, normal, düşük trafik ve derin tarama öncesinde yerel ağ maskesi ile sistem rotası karşılaştırılır. İlk adres ağ geçidi olabileceği için uygun alt ağlarda ikinci bir adres de kontrol edilir.
- Rota tutarsızlığında **İptal et** seçili gelir. **Taramaya devam et** yalnızca o tarama için geçerlidir. Kontrol hedeflere paket göndermez ve ağ ayarlarını değiştirmez.

### 3.9.26 sürümündeki değişiklikler

- Normal ve düşük trafik taramalarında betik, Nmap’in bildirdiği MAC adreslerini korur. Eksik adresler için taramanın farklı aşamalarındaki ARP kayıtlarını tam IP adresiyle eşleştirir.
- Yalnızca 53/TCP açık görünen ve MAC, cihaz adı veya web bulgusu bulunmayan adresler yeni betik raporlarında **Doğrulanamadı** bölümünde saklanır. Bu adresler cihaz sayısına eklenmez.

### 3.9.25 sürümündeki değişiklikler

- Normal, düşük trafik ve derin taramada HTTPX paneli işleme alınan, tamamlanan ve kalan URL sayılarını, yanıtları ve hataları gösterir. İlerleme yüzdesi ve tahmini kalan süre tamamlanan URL’lere dayanır.
- Otomatik CSV raporları ve **F4** çıktıları varsayılan olarak `~/Documents/host_avcisi` klasörüne kaydedilir. Uygulama `sudo` ile çalıştırıldığında da işlemi başlatan kullanıcının Belgeler klasörünü kullanır.
- Eski masaüstü raporları taşınmadan geçmişte görünmeye devam eder.

### 3.9.24 sürümündeki değişiklikler

- Derin taramada **İşlem durumu** açıkken panel, Naabu’nun yerel paket sayaçlarından ön keşif yüzdesini hesaplar. Yeterli ölçüm varsa bu aşamanın tahmini kalan süresini de gösterir.
- RustScan ön keşfinde geçen süre, açık port bildirilen cihaz sayısı ve benzersiz IP–port çifti sayısı canlı gösterilir.
- Cihaz analizine geçildiğinde ön keşif bilgileri yerini genel kuyruk ve aktif cihazın Nmap ilerlemesine bırakır.

### 3.9.23 sürümündeki değişiklikler

- Naabu veya RustScan ile başlatılan derin taramalarda panel, genel cihaz ilerlemesini ve aktif cihazın Nmap aşamasını birlikte gösterir.
- **Analiz ETA** cihaz kuyruğunun kalan süresini gösterir. **Aktif cihaz** bölümündeki yüzde, kalan süre ve yerel bitiş saati yalnızca o cihazın geçerli Nmap aşamasına aittir.
- Cihaz değiştiğinde panel önceki tahminleri temizler. Dar terminallerde de her iki ilerleme bilgisi görünür.

### 3.9.22 sürümündeki değişiklikler

- Doğrudan Nmap ile derin taramada **İşlem durumu** açıkken panel, cihaz sayaçlarının yanında Nmap’in bildirdiği aşamayı ve ilerleme yüzdesini gösterir.
- Tahmini kalan süre ve yerel bitiş saati yalnızca etkin aşamayı kapsar. Aşama değiştiğinde önceki tahminler temizlenir. Nmap’in bildirmediği değerler **—** ile gösterilir.

### 3.9.21 sürümündeki değişiklikler

- Derin tarama paneli analiz kuyruğundaki toplam, tamamlanan ve kalan cihaz sayılarını gösterir. Zaman aşımları ve belirsiz sonuçlar ayrı sayılır.
- Ön keşiften sonra panel, işlenen cihazların yüzdesini ve yeterli ölçüm varsa analiz aşamasının tahmini kalan süresini gösterir. Web ve rapor aşamaları bu tahmine dahil edilmez.
- Doğrudan Nmap taramasında sayaçlar XML kayıtları tamamlandıkça güncellenir. Bilinmeyen cihaz sayıları **?**, hesaplanamayan süre **—** ile gösterilir.

### 3.9.20 sürümündeki değişiklikler

- Canlı durum paneli ping, normal tarama, düşük trafik ve derin tarama için ilgili ayarları ve ilerleme bilgisini gösterir.
- Seçilen motor ile tarama sırasında gözlenen araçlar ayrı gösterilir. Panel, terminal genişliğine göre tek veya çift sütuna geçer.
- **D** ile ayar ayrıntılarını, **L** ile son olayları, **H** ile yardımı açıp kapatabilirsiniz.

### 3.9.19 sürümündeki değişiklikler

- [Çalışma ortamları ve kalıcı onaylar](#çalışma-ortamları-ve-kalıcı-onaylar) eklendi. **A** panelinden ortamı seçebilir ve varsayılan 90 günlük onay süresini değiştirebilirsiniz.
- **C → Cihaz kimlikleri** ekranından seçili ortamdaki onayları inceleyebilir, yenileyebilir veya silebilirsiniz.
- Otomatik taramalar aynı ortam ve kapsamdaki geçerli onayları hatırlar. Kimlik bilgileri çeliştiğinde geçmişler ayrı tutulur ve **Fark** ekranında yeniden onay istenir.

### 3.9.18 sürümündeki değişiklikler

- MAC bilgisi eksik cihazlar için yerel raporlardan [kimlik önerileri](#mac-bilgisi-eksik-olduğunda-kimlik-önerileri) üretilir. **Fark** ekranı, CSV, JSON ve HTML raporları güven seviyesini ve gerekçeleri gösterir.
- **A → Ağ ve raporlama** bölümünden önerileri, ekranda gösterimi ve raporlara kaydetmeyi ayrı ayrı yönetebilirsiniz.
- **J** ile geçmişleri birleştirmek için açık onay gerekir. **F4** ile sonucu yeni bir rapora kaydedebilirsiniz. Kaynak dosyalar değişmez.

### 3.9.17 sürümündeki değişiklikler

- [Cihaz geçmişi](#cihaz-geçmişi) artık önce benzersiz MAC adreslerini eşleştirir. MAC bilgisi yoksa aynı IP üzerinden takip sürer.
- **Fark** ekranı adres değişikliklerini **IP değişti**, **Cihaz değişti** veya **Kimlik belirsiz** olarak gösterir. DHCP ile IP değiştiğinde eşleşen cihazın geçmişi korunur.
- Cihaz ayrıntılarına tarihli IP geçmişi, CSV, JSON ve HTML raporlarına önceki IP bilgisi eklendi.

### 3.9.16 sürümündeki değişiklikler

- [Cihaz geçmişi](#cihaz-geçmişi) takibi eklendi. **A → Ağ ve raporlama** bölümünden takibi kapatabilir veya varsayılan 3 tarama ve 24 saat eşiklerini değiştirebilirsiniz.
- **Fark** ekranı, altyapı özeti ve raporlar **Muhtemelen ayrıldı** ve **Geri döndü** durumlarını gösterir. Kısmi taramalar ve zaman aşımları kayıp sayısını artırmaz.
- Cihaz ayrıntıları ve raporlar ilk ve son görülme tarihlerini, toplam görülme ve ardışık kayıp sayılarını gösterir.

### 3.9.15 sürümündeki değişiklikler

- **Fark** ekranı, güncel raporda kaydı bulunmayan cihazları **Doğrulanamadı** olarak gösterir. Hedef ağın veya kayıtlı filtrenin dışındaki adresler **Kapsam dışı** olarak işaretlenir.
- **D → Altyapı özeti** ile CSV, JSON ve HTML raporlarına tarama bütünlüğü, başlangıç kapsamı, rapor filtresi ve eksik sonuç sayıları eklendi.
- Önceki rapor seçildiğinde altyapı özeti, yalnızca karşılaştırmayla belirlenebilen eksik kayıtları ayrı gösterir.

### 3.9.14 sürümündeki değişiklikler

- **Fark** ekranı, Nmap’in zaman aşımı bildirdiği cihazları **Zaman aşımı** olarak gösterir. Bu kayıtlar için cihazın ağdan çıktığı veya portların kapandığı sonucu çıkarılmaz.
- Derin tarama ilerleme ekranı ile CSV, JSON ve HTML raporları hız profilini ve süre sınırının durumunu gösterir.
- Ayarlar panelindeki Nmap alanlarının **T** ve **T+X** etiketleri seçilen profile göre değişir. Süre sınırı açıklaması dar ekranlara da sığar.

### 3.9.13 sürümündeki değişiklikler

- Derin taramadaki Nmap script/host süre sınırları artık **varsayılan olarak kapalı**. Tarama, Nmap işlemi kendiliğinden bitene kadar kesilmeden çalışır.
- `A → Zaman aşımı sınırı` (yalnızca `X`) açıldığında seçili hız profiline göre script ve host üst süreleri uygulanır; kapalıyken `--script-timeout` ve `--host-timeout` Nmap’e gönderilmez.
- `--timeout-limits` CLI bayrağı eklendi. Normal `T` taraması ve Düşük Trafik Modu (`Z`) etkilenmez.

### 3.9.12 sürümündeki değişiklikler

- Derin taramaya **Tarama hız profili** eklendi (`A`, yalnızca `X`): `Dengeli`, `Agresif` ve `Düşük iz`. Normal `T` taraması ve Düşük Trafik Modu (`Z`) değişmez.
- Derin Nmap aşamasına script ve host üst süre sınırları eklendi (`--script-timeout`, `--host-timeout`). `Dengeli` mevcut Nmap zamanlama/minimum hızınızı korur; `Agresif` daha yüksek paket hızı, daha az retry ve daha kısa script süresi kullanır; `Düşük iz` T2 ve `--version-light` ile daha az probe gönderir.

### 3.9.11 sürümündeki değişiklikler

- Derin raporlarda olası cihaz rolleri belirlenirken Nmap servis bilgileriyle birlikte HTTPX teknolojileri de değerlendirilir.
- **Fark** ekranı aynı IP, port ve URL için iki raporda da bulunan HTTP durum kodlarını karşılaştırır. **Enter** ile değişen adres ve kodlar görüntülenir.
- İşletim sistemi tahmini raporlardan birinde eksikse bu durum değişiklik olarak gösterilmez.
- Cihaz ayrıntıları ve HTML raporları her tahmin için mevcut aile, üretici, cihaz türü ve nesil bilgilerini gösterir. CSV’de birincil tahmin altı ayrı sütunda yer alır.

### 3.9.10 sürümündeki değişiklikler

- Yeni bir araç kurulumu gerekmeden Nmap NSE profilleri eklendi: `standart`, `keşif (discovery)`, `zafiyet (vuln)`, `kimlik doğrulama (auth)` ve `geniş (discovery + vuln + auth)`. Profil yalnızca derin taramada (`X`) Nmap `--script` listesine eklenir; normal `T` taraması ve Düşük Trafik Modu (`Z`) değişmez.
- Nmap’in `VULNERABLE` bildiren NSE çıktıları cihaz detayında **NSE BULGULARI** bölümünde özetlenir; ham betik çıktıları **BETİK ÇIKTILARI** altında korunur.

### 3.9.9 sürümündeki değişiklikler

- Derin tarama (`X`) artık aynı oturumda HTTPX çalıştırır. Her web yanıtı URL, port, HTTP durum kodu, başlık, teknoloji ve TLS sertifika adıyla arayüzde, CSV/JSON/HTML raporlarında ve cihaz detayında korunur. Önceki raporlardaki HTTPX kayıtları kullanılmaz.
- `A` panelindeki **İşletim sistemi tespiti** anahtarı (`X`, varsayılan kapalı) derin taramada Nmap `-O --osscan-guess` çalıştırır. Tahmin ve Nmap güven yüzdesi cihaz detayında, raporlarda ve fark ekranında gösterilir.
- Derin taramaya tüm motor ayarları aktarılır: Naabu hız/timeout/retry, RustScan ulimit/batch/sıra, Nmap zamanlama/minimum hız ve HTTPX seçenekleri. [Ayar kapsamı](#derin-taramada-ayar-sınırları) tablosu güncellendi.

### 3.9.8 sürümündeki değişiklikler

- CSV, JSON ve HTML raporlarında aynı IP’deki HTTPX yanıtları URL, port ve HTTP durum koduyla ayrı ayrı gösterilir.
- Derin tarama raporları Nmap’in bildirdiği tekil ve toplu port durumlarını korur. Doğrulanamayan adresler cihaz sayısına eklenmeden ayrıca gösterilir.
- [Motor seçimi](#hangi-motoru-seçmeliyim) sırasında **T** ve **X** için kısa açıklamalar görünür. Naabu ve RustScan işlem süresi sınırları derin taramanın ön tarama aşamasında da geçerlidir. [Diğer ayarların kapsamına](#derin-taramada-ayar-sınırları) bakabilirsiniz.

### 3.9.7 sürümündeki değişiklikler

- Sağ üstte, kurulu sürümün altında son başarılı [güncelleme kontrolünün](#github-güncellemesi) sonucu görünür. Uygulama güncelse **Güncel** yazar. Güncellemeyi ertelerseniz yeni sürüm numarası veya kısa commit kimliği gösterilir.
- Uygulama, arayüzde veya terminalde yaptığınız kontrolün sonucunu hatırlar. Yeniden açıldığında GitHub’a bağlanmadan bu bilgiyi gösterir.

### 3.9.6 sürümündeki değişiklikler

- [Güncellemeyi](#github-güncellemesi) ertelerseniz ana ekranın sağ altında oturum boyunca yeni sürüm numarası görünür. Daha yüksek bir sürüm doğrulanamazsa kısa commit kimliği gösterilir.
- **Y** ile yükleme onayına dönebilir veya GitHub’da yeniden kontrol başlatabilirsiniz. **Derin tarama** seçiliyken sağ ok tuşuyla **Uygulama güncelle** seçeneğine geçebilirsiniz.

### 3.9.5 sürümündeki değişiklikler

- [Tek satırda kurulum](#tek-satırda-kurulum) macOS ve Linux’ta eksik bağımlılıkları listeler ve onayınızla paket yöneticisinden kurmayı dener.
- İlk açılışta GitHub’da güncelleme kontrolü için izin istenir. Sonraki kontrolleri `Y` veya `hostavcisi --upgrade` ile başlatabilirsiniz. Yükleme için ayrıca onay gerekir.
- [Ağ ve rota bilgisi](#ağ-ve-rota-bilgisi) varsayılan olarak kapalıdır. Ayarlardan yalnızca ekranda göstermeyi veya raporlara da kaydetmeyi seçebilirsiniz. `V` ile ayrıntıları açabilirsiniz.

### 3.9.4 sürümündeki değişiklikler

- **Düşük Trafik Modu** yeni adıyla menüde ve yardım metinlerinde yer alıyor. `Z` kısayolu ve `--stealth` seçeneği korunuyor.
- **D** özeti, **F4** ekranı ve CSV, JSON, HTML raporları tarama süresini ve doğrulanabilen gönderim miktarını gösteriyor.
- Nmap’in ham paket sayaçları ve ping verisi ayrı alanlarda saklanıyor. [Ölçüm kapsamı](#tarama-süresi-ve-trafik) filtreleme ve yeniden kaydetme sırasında korunuyor.

### 3.9.3 sürümündeki değişiklikler

- Normal ve derin raporlar seçilen TCP profilini ve port listesini saklar. **Fark** ekranı kapsam dışı kalan portları ve kapsamı bilinmeyen eski kayıtları ayırt eder.
- 🧭 **Well-known + yaygın** profilindeki 1.089 portun tamamı için çevrimdışı servis ipucu veya IANA kayıt durumu gösterilir.
- **D** özeti ve HTML raporları en sık görülen 100 TCP portunu ve olası cihaz rollerini gösterir. **Enter** ile rol tahmininin dayanaklarını inceleyebilirsiniz.
- CSV ve JSON raporlarına emojili cihaz rolleri eklendi. Tarama profillerinin port listeleri korundu.

### 3.9.2 sürümündeki değişiklikler

- Derin tarama artık **A** panelinde seçilen motoru kullanır.
- Ayarların yanındaki **T** etiketi yalnızca ağ taramasında, **T+X** etiketi her iki taramada geçerli olan ayarları gösterir.
- Ana menünün sağ alt köşesinde uygulamanın yönetici yetkisiyle çalışıp çalışmadığı görünür.

### 3.9.1 sürümündeki düzeltmeler

- **Fark** sekmesi iki derin raporda yalnızca servis sürümü değişen cihazları da gösterir. **Enter** ile önceki ve güncel sürümleri inceleyebilirsiniz.
- Dosya sahipliği devredilemezse raporun okuma izinleri genişletilmez. Üretici listesi güncellenirken aynı hata oluşursa mevcut liste korunur.
- Bash testleri uygulamanın kendi işlevlerini kullanır ve GitHub Actions üzerinde Python testleriyle birlikte çalışır.

### 3.9 serisinde öne çıkanlar

- **Düşük Trafik Modu:** ARP-only keşif, düşük hızlı Naabu/RustScan/Nmap profili, HTTPX eşzamanlılık tavanları, rastgele sıra ve güncelleme/yönlendirme gibi ekstra trafiğin kapatılması.
- **Ana menüden motor ve parametre seçimi:** `A` panelinde `auto`/`naabu`/`rustscan`/`nmap`; motora göre Naabu, RustScan, Nmap ve HTTPX ayarları.
- **Yapılandırılmış derin tarama:** `X` artık normal taramayla aynı port listesini kullanır ve seçilen motoru izler (Naabu/RustScan önce açık portları bulur, Nmap servis/sürüm ve betikleri çalıştırır); Nmap XML sonucu **Bulgular** listesine dönüşür, detayda servis/sürüm, web başlığı, TLS CN ve betik çıktıları görünür.
- **Daha temiz raporlar:** `(incomplete)` ARP gürültüsü filtrelenir, `NSOCK ERROR` uyarıları gizlenir, sahte “Derin” etiketi yazılmaz ve sudo ile kaydedilen dosyalar kullanıcı sahipliğine geri verilir.
- **Modern terminal arayüzü:** Dinamik sığan tablo sütunları, bölümlü cihaz detayı, sabit xterm-256 renk paleti (camgöbeği/kırmızı/yeşil) ve genişletilmiş klavye kısayolları.
- **Port tarama modları:** Varsayılan 38 port, yaygın/kurumsal 100 port, 1089 portluk well-known + yaygın set ve özel liste; `T` ve `X` aynı seçimi kullanır.
- **Emoji etiketler:** Port, üretici ve intel etiketleri arayüzde ve CSV/JSON raporlarında emojiyle korunur; derin tarama da aynı kategori etiketlerini üretir.
- **Kalıcı istihbarat ve merkezi rapor:** `httpx` teknolojileri artık `TECH` sütununda saklanır; hostname akıllı etiketlemeye katılır; TUI derin taraması otomatik olarak rapor klasörüne CSV yazıp rapor geçmişine ekler.
