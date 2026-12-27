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

Host Avcısı, macOS ve Linux için Türkçe bir terminal arayüzüdür. Yerel ağdaki cihazların ping yanıtlarını kontrol edebilir, Bash betiğinin kaydettiği raporları inceleyebilir ve iki rapor arasındaki değişiklikleri karşılaştırabilirsiniz.

## Hızlı başlangıç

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

## Geliştirme ve test

Yerel adresleri listelemek için Linux’ta `ip` (`iproute2`), macOS’ta `ifconfig` kullanılır. Erişilebilirlik kontrolü için `ping`, üretici listesini güncellemek için `curl` gerekir.

```bash
./hostavcisi --version
python3 -m unittest discover -s tests
bash -n host_avcisi.sh
bash tests/test_host_avcisi.sh </dev/null
```

[MIT lisansı](LICENSE) · [Göktuğ Örgün](https://github.com/goktugorgn)
