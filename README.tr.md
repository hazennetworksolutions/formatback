<p align="center"><img src="assets/formatback-banner.png" alt="FormatBack, by Hazen Network Solutions" width="100%"></p>

# FormatBack

Hızlı formatlanmış bir NTFS diskteki dosyalarını geri getirir. Format sonrası üstüne Windows kurulmuş olsa bile
çalışır: eski klasör ağacını dosyaların gerçek adları ve tarihleriyle yeniden kurar.

**[Tanıtım sayfası ve adım adım rehber](https://hazennetworksolutions.github.io/formatback/?lang=tr)** ·
**[İndir](../../releases/latest)** · [English](README.md)

<p align="center"><img src="docs/img/app-done.png" alt="Kurtarma bittikten sonra FormatBack penceresi (demo diskler)" width="100%"></p>

---

Hızlı format dosyalarını silmez. Sadece diskin başına yeni ve boş bir dosya sistemi yazar. Eski dosya kayıtları,
klasör dizinleri ve dosyaların içerikleri, üzerlerine bir şey yazılana kadar yerinde durur.

Çoğu kurtarma programı diski "kazır": bilinen dosya türlerinin başlangıçlarını arar ve bulduğunu `f12345.jpg` gibi
numaralı dosyalar olarak kaydeder. FormatBack ise eski dosya sisteminin kendisini okur. Böylece numaralı dosya
yığını yerine şunu alırsın:

```
Users/Alex/Pictures/2014 Tatil/IMG_0412.JPG     çekim 2014-07-19, değiştirme 2014-07-19
```

Ayrıca her dosya için içeriğin sağlam olup olmadığını da söyler.

**Durum:** Sadece Windows için. Windows 11'de kullanıldı; Windows 10'da çalışması beklenir ama denenmedi. Gerçek
bir 1 TB sabit diskte (yeniden bölümlenmiş ve kısmen üzerine yazılmış) ve içeriği bilinen, hızlı formatlanmışlar
da dahil yapay NTFS disklerden oluşan bir test setiyle denendi. Güvenli silmedeki NVMe Sanitize deneyseldir.

## Ne geri gelir

- **Eski dosya sistemi:** formattan önceki dosyalar, adları, klasörleri ve tarihleriyle.
- **Formattan önce silinmiş dosyalar:** kayıtları hâlâ duruyorsa.
- **Diskte şu an görünen dosyalar:** varsa.
- **Kazınan dosyalar:** kaydı tamamen kaybolmuş, içeriğinden bulunan adsız dosyalar.
  [PhotoRec](https://www.cgsecurity.org/wiki/PhotoRec) ile, isteğe bağlı.
- **Kişisel dosyaların tek yerde:** sağlamlık kontrolünden geçen fotoğraf, video, müzik ve belgeler, yıllara göre.
  Sistem dosyaları ve kopyalar ayıklanır.
- **Bir rapor** (`REPORT.html`): ne bulundu, ne sağlam, şimdi ne yapmalı. Pencerede ayrıca bir sonuç görünümü:
  türlere göre sayılar, yıllara göre fotoğraf ve videolar, fotoğraflardan bir örnek.

Saatlerce imaj almadan önce **hızlı bakış** diskin yaklaşık %1'ini okur (salt-okunur, bir dakikadan kısa) ve kaç eski
dosya, fotoğraf ve belge gördüğünü, hangi yıllardan olduklarını söyler; hiçbir şey çıkmayacak bir diski atlayabilirsin.

## Diskini nasıl korur

Kurtarılacak diskten sadece **okunur**, hem de bir kez.

1. **Koruma.** Diski takmadan önce FormatBack, Windows'a yeni diskleri açmamasını söyler (SAN ilkesi `OfflineAll`,
   otomatik bağlama kapalı). Yine de açılan yeni bir disk birkaç saniye içinde kapatılır ve salt-okunur yapılır.
   Windows'un onu "onarmaya" ya da üstüne yazmaya fırsatı olmaz.
2. **Tek imaj.** Disk, sektör sektör başka bir sürücüdeki imaj dosyasına kopyalanır. Disk salt-okunur açılır
   (`GENERIC_READ`). Önce okunabilen yerler alınır; sorunlu bölgeler sonra ve ancak sen onay verirsen yeniden
   denenir. İmaj alma durdurulup devam ettirilebilir. Bitince imajın özeti alınır ve imaj kilitlenir.
3. **Her iş imaj üzerinde.** Ondan sonraki her adım diski değil imajı okur. İmaj kilitlenince diski çıkarabilirsin.
4. **Yazarak onay.** Disk seçmek hiçbir şeyi değiştirmez. Bir diski değiştiren ya da saatler süren her adım önce ne
   olacağını (disk, seri numarası, boyut, sürücü harfleri, yöntem) gösterir, sonra `IMAGE`, `TARGET` ya da
   `ERASE-1A2B` gibi bir kelimeyi yazmanı ister.

Sistem diski (C:) hiçbir işlem için gösterilmez.

## Gerekenler

- Windows 11 (Windows 10 denenmedi), 64 bit, yönetici izni.
- Bir şey kurmak gerekmez: indirilen dosyada Python'un kendi kopyası var. Kaynak koddan çalıştırmak istersen
  [Python 3.11 ya da üstü](https://www.python.org/downloads/windows/) kur; FormatBack sadece onun standart
  kütüphanesini kullanır.
- Microsoft Edge (Windows'la gelir). Uygulama penceresi bilgisayarındaki yerel bir sayfadır; hiçbir şey dışarı
  gitmez.
- **İmaj ve sonuçlar için yer:** kurtarılacak diskin yaklaşık iki katı. FormatBack bunun için boş dahili diskleri
  tek sürücüde birleştirebilir. **O disklerdeki her şey silinir.**
- İsteğe bağlı: kazıma için PhotoRec. Windows için TestDisk & PhotoRec'i
  [cgsecurity.org](https://www.cgsecurity.org/wiki/TestDisk_Download) adresinden indir ve `windows\photorec\`
  klasörüne aç.

## Başlarken

1. [Releases](../../releases) sayfasından `FormatBack-<version>-windows.zip` dosyasını indir ve örneğin
   `C:\FormatBack` klasörüne aç.
2. **Kurtarılacak diski henüz takma.**
3. `windows\FormatBack.bat` dosyasına çift tıkla ve yönetici iznine **Evet** de. Sonraki açılışlar için masaüstüne
   bir kısayol konur. Pencerede sağ üstten **TR** seçilebilir.
4. Pencerede:
   1. **Koruma → Aç.** Bundan sonra Windows yeni diskleri açmaz.
   2. **Hedef → Hazırla.** İmaj ve sonuçlar için boş disk(ler)i seç.
   3. **Yeni disk kurtar.** İstendiğinde diski tak. FormatBack onu seri numarasından tanır, sağlığını kontrol
      eder, imajını alır ve dosyaları kurtarır. Saatler sürer; durdurup sonra devam edebilirsin.
5. Diskin kartından raporu aç. Dosyaların `RECOVERED` klasöründe.

Pencerenin üstündeki kutu her an şimdi ne yapman gerektiğini tek cümleyle söyler. Pencereyi kapatırsan çalışan adım
arkada biter, sonra FormatBack kapanır. İzlemek için yeniden aç.

### Windows diski biçimlendirmeyi ya da onarmayı önerirse

**Hayır** ya da **İptal** de. Disk tıkırdıyorsa, takılıyorsa ya da çok yavaşladıysa dur ve yeniden deneme: mekanik
arızalı disk için bir veri kurtarma laboratuvarı gerekir; her fazladan dönüş durumu kötüleştirebilir.

## Sonuç klasörü

```
DISK01/
  disk.img, disk.map         imaj ve okunan / okunamayan yerlerin haritası
  recon/                     analiz (analysis.json, kayıt veritabanı)
  RECOVERED/
    REPORT.html              buradan başla
    VOL1_old/                eski dosya sistemi: klasörlerin, adların ve tarihlerin
    VOL1_old/$ORPHANS/       üst klasörü bilinmeyen dosyalar
    VOL1_old/$DELETED/       formattan önce silinmiş dosyalar
    VOL2_current/            diskte şu an görünenler
    CARVED/                  içeriğinden bulunan adsız dosyalar
    SELECTED/                fotoğraf, video, ses ve belgelerin, yıllara göre (bağlantı; ek yer kaplamaz)
    VIDEO_REPAIR/            eksik dizini bulunup onarılan videolar
    VOLn_old.manifest.csv    her dosya: durum, boyut, SHA-256, NTFS'in 8 zaman damgası
    validation.csv           her dosyanın sağlamlık kontrolü
```

| Durum | Anlamı |
|---|---|
| `OK` | Tamamı okundu, üstüne bir şey yazılmamış, yapısı sağlam. |
| `SUSPECT`, `BAD_SIGNATURE` | Yanlış olabilir. Açıp bak. |
| `PARTIAL`, `OVERWRITTEN` | Bir kısmının ya da tamamının üstüne yeni veri yazılmış. |
| `ZEROED` | Alan tamamen sıfır: TRIM (SSD) ya da tam format silmiş. Geri gelmez. |
| `INCOMPLETE` | Dosyanın yerinin bir kısmı bilinmiyor ya da okunamadı. |

## Diski satmadan önce: güvenli silme

**Diski güvenli sil**, diskin her sektörüne sıfır yazar, sonra diskin tamamını geri okuyup her baytın sıfır
olduğunu kontrol eder. Alıcıya gösterebileceğin, seri numarası kısmen gizli bir rapor yazar.

- Sabit diskler için bu, NIST SP 800-88 Rev. 2'deki *Clear* seviyesidir: doğrulanmış tek geçiş yeterlidir.
- SATA SSD, USB bellek ve hafıza kartlarında yazarak diskin yedek alanına ulaşılamaz; rapor bunu açıkça yazar. Veri
  çok hassassa bunlar için güvenli yol fiziksel imhadır.
- **NVMe diskler** diskin kendi **Sanitize** komutuyla (Crypto Erase ya da Block Erase) silinebilir; bu, yedek alana da
  ulaşır (*Purge*). Önce ve sonra 1024 örnek sektör karşılaştırılır. Bu **deneysel**dir: önce ihtiyacın olmayan bir
  diskte dene.
- Sistem diski, hedef ve FormatBack'in bulunduğu disk hiç gösterilmez. Kendi disklerin (korumayı açarken
  kaydedilenler) gösterilir ama "senin" diye ve üzerlerinde ne kadar veri olduğuyla işaretlenir; böyle bir disk
  ancak kelimesini yazdıktan sonra Windows için kapatılır. Onay kelimesi o diskin seri numarasının son dört
  karakterini içerir (`ERASE-1A2B`).
- Rapor, ne yapıldığını ve ne geri okunduğunu kaydeder. Bir sertifika değildir. Her silme pencerede listelenir; raporu
  (ve ilan için kopyası) oradan açılabilir ya da yeniden üretilebilir.

**Diski Windows'a geri ver**, silinmiş ya da imajı tamamlanmış bir diski, seçtiğin bir sürücü harfiyle yeniden
açar. Silinmiş bir disk hedef olarak da seçilebilir.

## Sınırlar

- Eski dosya sistemi **NTFS** olmalı. FAT32, exFAT ve diğerleri sadece kazınır.
- Windows Vista ve sonrasında **tam format** (hızlı değil) her yere sıfır yazar. Hiçbir şey geri gelmez.
- **SSD**'lerde Windows formatlarken genellikle TRIM gönderir, disk de sonra sıfır döndürür. `ZEROED` bekle.
- **BitLocker** ile şifrelenmiş birimler anahtar olmadan okunamaz.
- Formattan sonra Windows'un yazdıkları (kurulum, güncellemeler, yeni dosyalar) kalıcı olarak gitmiştir. Rapor
  bunun ne kadar olduğunu gösterir.

## Lisans

Copyright 2026 Hazen Network Solutions. [Apache Lisansı 2.0](LICENSE) ile lisanslıdır. FormatBack adı ve logosu bu
lisansa dahil değildir (lisansın 6. bölümü).

Bu yazılım hiçbir garanti olmadan sunulur. Veri değerliyse ve disk arızalanıyorsa önce bir veri kurtarma
laboratuvarına git.
