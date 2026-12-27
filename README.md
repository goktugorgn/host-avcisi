<p align="center">
  <img src="assets/logo.png" width="450" alt="Host Avcısı">
</p>

[![Google Gemini](https://img.shields.io/badge/Google%20Gemini-886FBF?logo=googlegemini&logoColor=fff)](#)
[![Bash](https://img.shields.io/badge/Bash-4EAA25?logo=gnubash&logoColor=fff)](#)
[![Speed](https://img.shields.io/badge/Performance-Optimized-red.svg)](#)
[![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux-lightgrey.svg)](#)
[![Author](https://img.shields.io/badge/Geli%C5%9Ftirici-G%C3%B6ktu%C4%9F%20%C3%96rg%C3%BCn-blue?style=flat-square)](#)
[![License](https://img.shields.io/badge/lisans-MIT-blue.svg)](#)

# Host Avcısı 3.0.0

**Host Avcısı**, macOS ve Linux üzerinde çalışan bir ağ keşif ve altyapı analiz aracıdır. Bash betiği cihaz ve servis bilgilerini raporlar. 3.0 ile gelen Türkçe terminal arayüzünde yerel ağın erişilebilirliğini kontrol edebilir, eski CSV raporlarını açabilir ve iki tarih arasındaki değişiklikleri inceleyebilirsiniz.

[Özellikler](#özellikler) · [Kurulum](#kurulum) · [Terminal görünümü](#terminal-görünümü) · [Kullanım örnekleri](#kullanım-örnekleri) · [Seçenekler](#seçenekler) · [Örnek çıktı](#örnek-çıktı)

## Özellikler

### Bash betiği

| Özellik | İşlev |
| --- | --- |
| Çoklu motor desteği | Betik Naabu, RustScan ve Nmap ile çalışır. Kullanılan motor ve kurulu araçlar raporun içeriğini etkiler. |
| Temel tarama ve derinlemesine analiz | Standart sonuçlarda açık portlar, derin analizde servis ve sürüm ayrıntıları yer alabilir. |
| Web ve TLS bilgileri | ProjectDiscovery httpx entegrasyonu web başlıklarını, teknoloji bilgilerini ve sertifika ayrıntılarını değerlendirir. |
| Gizli mod (Stealth) | Bash betiğine özgü bir keşif modudur. Terminal arayüzündeki ping işleminden bağımsızdır. Ağda görünmezlik garantisi vermez. |
| MAC ve üretici bilgisi | Yerel IEEE OUI listesiyle üretici eşleştirmesi yapar. Yerel olarak atanmış bir adres (LAA) rastgele oluşturulmuş olabilir. Bu adreslerde üretici bilgisi yanıltıcı olabilir. |
| İlerleme ve bildirimler | Betik işlem aşamasını ve geçen süreyi gösterir. Desteklenen sistemlerde işlem bitince masaüstü bildirimi gönderir. |
| Excel uyumlu CSV | Kaydedilen raporlar 3.0 arayüzünde doğrudan açılır. |

### Akıllı etiketleme ve altyapı özeti

Betik, üretici ve servis bilgilerine göre bir cihaza birden fazla etiket verebilir. **Bulgular** sekmesinde bir satırı seçip **Enter** ile etiketlerin yanındaki üretici, başlık ve TLS bilgilerini inceleyin.

| Etiket örnekleri | Anlamı |
| --- | --- |
| 🛠️ iLO · IPMI · iDRAC | Sunucu yönetim arabirimleri |
| 🏗️ Enterprise | Kurumsal donanım |
| 🧊 ESXi · Proxmox | Sanallaştırma platformları |
| NAS · Storage | Ağ depolama sistemleri |
| 📹 CCTV · IoT | Kamera ve bağlı cihazlar |
| 🍎 Apple/AirPlay | Apple cihazları ve medya servisleri |

**D** ile açılan özet, cihaz ve açık port toplamlarının yanında kurumsal donanım, IoT, sanallaştırma, depolama, ağ ekipmanı ve Apple/AirPlay sayılarını gösterir. Kategoriler rapordaki etiketlerden hesaplanır. Aynı cihaz farklı kategorilerde sayılabilir.

### 3.0 terminal arayüzü

- **Betik** sekmesi yerel adres seçimini, otomatik maske önerisini, ping kontrolünü ve rapor filtrelerini bir araya getirir.
- **Bulgular** sekmesinde eski Bash raporlarını, **Fark** sekmesinde iki rapor arasındaki değişiklikleri görebilirsiniz.
- **Çıktı** sekmesinden Excel için CSV, tekrar işlemek için JSON veya tarayıcıda okumak için HTML kaydedebilirsiniz.

Arayüz ve betik aynı üretici listesini ve CSV biçimini kullanır. Arayüzden başlatılan ağ işlemi ping kontrolüdür. Betiğin port taraması, derin analiz ve gizli mod işlemleri arayüzden başlatılamaz.

## Kurulum

### Gereksinimler

Python 3.9 veya üzeri, `curses`, Bash ve en az **68 sütun × 21 satır** boyutunda UTF-8 destekli bir terminal gerekir. Arayüz için `sudo` veya `pip` kurulumu gerekmez.

```bash
git clone https://github.com/goktugorgn/host-avcisi.git
cd host-avcisi
./hostavcisi
```

`./host_avcisi.sh --ui` aynı arayüzü açar. Mevcut bir CSV veya JSON raporunu doğrudan açmak için `./hostavcisi rapor.csv` komutunu kullanabilirsiniz.

Her dizinden `hostavcisi` komutuyla başlatmak için proje klasöründe aşağıdaki komutları çalıştırın. `~/.local/bin` dizininin `PATH` içinde olduğundan emin olun.

```bash
mkdir -p "$HOME/.local/bin"
ln -s "$PWD/hostavcisi" "$HOME/.local/bin/hostavcisi"
```

Başlatıcı, `avci/` paketini ve `host_avcisi.sh` betiğini proje klasöründen kullanır. Klasörü taşırsanız bağlantıyı güncelleyin.

## Terminal görünümü

Pencerenin genişliği değiştikçe paneller yeniden boyutlanır. Logo solda, sürüm bilgisi sağda kalır. Aşağıdaki önizleme 110 × 24 boyutundaki başlangıç ekranını gösterir.

```text
  ░█░█░█▀█░█▀▀░▀█▀░░░░░█▀█░█░█░█▀▀░▀█▀░█▀▀░▀█▀                                              v3.0.0  ·  UTF-8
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
  │  otomatik                                      │   │  M  MAC üreticisi                                 │
  │  P Ping başlat   Filtrele                      │   │                                                   │
  │  L Bu cihaz      Temizle                       │   │                                                   │
  └────────────────────────────────────────────────┘   └───────────────────────────────────────────────────┘
    IP girin veya L ile adres seçin. O ile rapor açın.



  ──────────────────────────────────────────────────────────────────────────────────────────────────────────
  Betik raporu seçilmedi   ·   0 cihaz   ·   0 açık port

  P Ping başlat   L Cihaz   Tab Seç   Enter Onayla   Q Çık
```

## İlk kullanım

1. **Betik** sekmesinde `L` ile bu cihazın bir ağ adresini seçin veya IPv4 adresi girin. `Enter` ile alt ağ önerisini kontrol edin. Arayüz önce eşleşen yerel arabirimin maskesini kullanır. Eşleşme bulamazsa özel adresler için `/24`, diğer adresler için `/32` önerir.
2. Tek cihaz için `/32` kullanın. Alt ağı CIDR biçiminde veya `255.255.255.0` gibi bir maskeyle belirtebilirsiniz. **Filtrele** açık rapordaki satırları süzer. İki alanı da boş bırakırsanız tüm satırları görürsünüz.
3. `P` ile yalnızca yetkili olduğunuz, doğrudan bağlı özel IPv4 ağlarında ping kontrolü başlatın. Desteklenen aralık `/24` ile `/32` arasındadır. `Esc` işlemi iptal eder ve önceki sonuçları korur.

**Ping yanıtı gelmemesi cihazın kapalı olduğunu göstermez.** Ping yalnızca erişilebilirliği kontrol eder. MAC adresi, üretici ve açık port bilgilerini görmek için bu verileri içeren bir raporu `O` ile açın.

## Sekmeler ve kısayollar

| Sekme | Kullanım |
| --- | --- |
| `F1` / `K` · Betik | IP ve maske seçin, raporu filtreleyin veya ping kontrolü yapın. |
| `F2` / `E` · Bulgular | Bir cihazı seçip `Enter` ile rapordaki ayrıntılarını açın. `D` ile altyapı özetini görün. |
| `F3` / `F` · Fark | `B` ile önceki raporu seçin ve cihazları IP adresine göre karşılaştırın. |
| `F4` / `R` · Çıktı | Sağ ve sol oklarla CSV, JSON veya HTML seçin. `Tab` ile hedef klasöre geçin ve `Enter` ile kaydedin. |

- `S` son betik raporunu, `G` rapor geçmişini, `O` dosya seçiciyi açar.
- `M` yerel `mac-vendor.txt` dosyasından üretici arar. `U` onayınızla IEEE üretici listesini indirip doğruladıktan sonra bu dosyayı değiştirir.
- `N` kayıt bildirimini, `I` işlem durumu gösterimini açıp kapatır.
- `Tab` odağı değiştirir, `Ctrl+U` etkin alanı temizler, `Esc` geri döner, `Q` uygulamayı kapatır.

CSV ve JSON çıktılarını yeniden açabilirsiniz. HTML çıktısını tarayıcıda görüntüleyebilirsiniz. Varsayılan kayıt konumu `~/Desktop` dizinidir. Bu dizin yoksa uygulama ev dizinini kullanır.

## Kullanım örnekleri

### Terminalden başlatma

Proje dizininde aşağıdaki komutlardan birini kullanın. İlk ikisi aynı ekranı açar. Son ikisi mevcut bir raporla başlar.

```bash
./hostavcisi
./host_avcisi.sh --ui
./hostavcisi "$HOME/Desktop/rapor.csv"
./host_avcisi.sh --ui "$HOME/Desktop/rapor.json"
```

### Tek cihazı veya bir alt ağı raporda bulma

**O** ile bir rapor açın. **F1** sekmesinde aşağıdaki değerlerden birini girip **Filtrele** seçeneğini kullanın. Filtre yalnızca açık raporu okur.

| IPv4 adresi veya CIDR | Alt ağ / maske | Görünen kayıtlar |
| --- | --- | --- |
| `192.0.2.15/32` | Boş | Yalnızca 192.0.2.15 |
| `192.0.2.15/24` | Boş | 192.0.2.0/24 içindeki kayıtlar |
| `192.0.2.15` | `255.255.255.0` | Aynı /24 içindeki kayıtlar |
| Boş | Boş | Tüm kayıtlar |

### Bir ProLiant sunucusunun kaydını inceleme

Örneğin aşağıdaki içeriği UTF-8 olarak `ornek.csv` adıyla kaydedin. Adresler ve cihaz bilgileri temsilidir.

```csv
IP;MAC;VENDOR;OPEN_PORTS;CF;TITLE;SSL/TLS;LABELS
192.0.2.15 (sunucu-01);02:00:00:00:00:15;HPE;443;;ProLiant DL380 - iLO;sunucu-01.example;Enterprise,iLO
192.0.2.20 (depo-01);02:00:00:00:00:20;Ornek NAS;443;;Depolama;depo-01.example;Storage
```

```bash
./hostavcisi ornek.csv
```

**F2** ile `sunucu-01` satırını seçip **Enter** tuşuna basın. Bu örnekte model bilgisi başlıkta, yönetim arabirimi ise etiketlerde görünür. Gerçek raporda yalnızca HPE üretici adı veya iLO etiketi varsa kesin modeli doğrulamak için kurumun donanım kaydına bakın.

### İki raporu karşılaştırma

1. Örnekteki dosyayı `yeni.csv` adıyla kopyalayın. Kopyadaki `depo-01` satırını silin ve `sunucu-01` başlığını değiştirin.
2. `./hostavcisi yeni.csv` komutuyla güncel raporu açın. **F3 → B** ile önceki rapor olarak `ornek.csv` dosyasını seçin.
3. Sunucu için **Değişti**, depolama cihazı için **Çıktı** görünür. Yalnızca güncel raporda bulunan IP adresleri **Eklendi** olarak işaretlenir.

Karşılaştırma anahtarı IP adresidir. DHCP nedeniyle bir cihazın adresi değiştiğinde eski ve yeni adresler iki ayrı kayıt olarak görünebilir.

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
| `--save` | Bash sonuçlarını CSV olarak kaydeder. Arayüzde **F4** ile biçim seçebilirsiniz. |
| `--no-progress` | Betiğin ilerleme göstergesini kapatır. Arayüzün kendi işlem durumu ayarı **I** tuşundadır. |

**Rapor geçmişi** varsayılan kayıt dizininde `host-avcisi-*.csv` adına uyan dosyaları arar. Farklı adla veya başka dizine kaydettiğiniz bir dosya geçmişte görünmüyorsa **O** ile açın.

## Örnek çıktı

Klasik Bash betiğinin tablo görünümü aşağıdadır. Yeni terminal arayüzünün [başlangıç ekranı](#terminal-görünümü) yukarıda yer alır.

![Klasik Host Avcısı betiğinin terminal çıktısı](assets/ui_screenshot.png)

## Geliştirme ve test

Yerel adresleri listelemek için Linux’ta `ip` (`iproute2`), macOS’ta `ifconfig` kullanılır. Erişilebilirlik kontrolü için `ping`, üretici listesini güncellemek için `curl` gerekir.

```bash
./hostavcisi --version
python3 -m unittest discover -s tests
bash -n host_avcisi.sh
bash tests/test_host_avcisi.sh </dev/null
```

## Katkıda bulunma

Hata bildirimlerini ve önerilerinizi [GitHub Issues](https://github.com/goktugorgn/host-avcisi/issues) üzerinden paylaşabilirsiniz. Görüntüleme sorunlarında işletim sistemini, terminal boyutunu ve Host Avcısı sürümünü belirtin. Ekran görüntülerinden gerçek cihaz adlarını ve adreslerini kaldırın.

[MIT lisansı](LICENSE) · [Göktuğ Örgün](https://github.com/goktugorgn)
