<p align="left">
  <img src="assets/app-icon.png" alt="FM X-Ray Logo" width="84" />
</p>

# FM X-Ray

Windows 10/11 x64 • .NET 8 • React 19 • MIT • 0.2.1 önizleme

Bir dosyayı açmadan önce sürükleyip bırakın veya **Dosya seç** düğmesini kullanın. İlk tarama yerel olarak yapılır. Ayarlardan Gezgin’de **X-Ray ile Tara** komutunu, izleme süresini, etkileşimli modu ve isteğe bağlı özet sorgularını yönetebilirsiniz. **JSON** raporunda özel dosya yolları, komutlar ve adresler bulunabilir.

## Kurulum ve derleme

FM-XRay-Setup-x64.exe dosyasını normal kullanıcı olarak çalıştırın. Bu önizleme imzasızdır. .NET kurulum paketine dahildir. [WebView2 Runtime](https://developer.microsoft.com/microsoft-edge/webview2/) gereklidir.

Kaynak koddan derlemek için Windows x64, .NET 8 SDK, Node 22.12+ ve PowerShell kullanın. Çözüm klasöründe aşağıdaki komutu çalıştırın.

```powershell
./build.ps1 -Installer
```

Kurulum paketi için Inno Setup 6 gereklidir. Yalnızca publish klasörünü oluşturmak için -Installer parametresini kaldırın. Boş bir çıktı klasörü seçin. Geliştirme için şu komutları kullanabilirsiniz.

```powershell
cd src/ui
npm ci
npm run build
cd ../..
dotnet build -c Release
dotnet test -c Release
dotnet run --project src/FmXRay.Desktop -c Release
```

Canlı mod için agent klasörüne tek dosya olarak yayımlanmış SandboxAgent gerekir. Yukarıdaki geliştirme komutları statik modu başlatır. Analiz ve puanlama Core, WebView2 köprüsü Desktop, yalıtılmış çalıştırma SandboxAgent, arayüz src/ui altındadır.

## Raporu okuma

- 0–24 düşük risk, 25–69 şüpheli, 70–100 yüksek risk. Sıfır puan güvenlik garantisi vermez. İmzasızlık ve paketleme tek başına puan eklemez. Tuzak dosyası uyarısı 100 puandır. Dosya içindeki bir adres veri aktarıldığını kanıtlamaz.
- SHA-256 dosyanın tamamını kapsar. 24 MiB üstünde dizeler ilk 16 MiB, son 8 MiB ve aralıklı bloklarda aranır. Entropi bölüm başına en fazla 256 KiB üzerinden hesaplanır. Standart PE içe aktarmaları incelenir. Arşivler ve paketli kod açılmaz. Süre donanıma ve içeriğe bağlıdır.
- WinVerifyTrust yerel önbelleği kullanır. 128 MiB’a kadar SHA-256 katalog imzası da denetlenir. Zaman damgası sağlayıcı bildirdiğinde görünür.
- İsteğe bağlı VirusTotal ve MalwareBazaar sorgularında seçilen hizmete yalnızca özet ve API anahtarı gönderilir. Dosya yüklenmez. Anahtar oturum belleğinde tutulur. Üç veya daha fazla VirusTotal tespiti ya da MalwareBazaar eşleşmesi 85 puan ekler.

## Yalıtım sınırları

**Canlı mod deneyseldir.** Sandboxie-Plus 1.19.2 tek bir Windows x64 sisteminde zararsız örneklerle denendi. Windows Sandbox henüz doğrulanmadı. Önce tek kullanımlık bir test bilgisayarında zararsız örneklerle deneyin. Hassas verilerin bulunduğu bilgisayarlarda şüpheli yazılımları çalıştırmayın.

1. Windows Sandbox önceliklidir. Ağ ve pano kapatılır. Tek dosya ve yardımcı uygulama salt okunur, rapor klasörü yazılabilir bağlanır. Yan dosya gerektiren kurulumlar başarısız olabilir. Sanal makine modeli, kullanıcı, yollar ve dosya özeti kontrol edilir.
2. [Sandboxie-Plus](https://sandboxie-plus.com/downloads/) standart Program Files konumunda aranır. Windows çekirdeği ortaktır. Yetki azaltma, ağ ve profil engelleri istenir, kurallar geri okunur. Diğer özel dosyalar okunabilir. Korumalı gerçek yollar engelli kalır. Dokuz tuzak yalnızca kutudaki geçici profilde oluşturulur. Hedef ve alt işlemleri için USERPROFILE, APPDATA ve LOCALAPPDATA bu profile yönlendirilir. Bir dosyanın açılması veya bilgilerinin değişmesi belirli bir işlemin veri okuduğunu ya da aktardığını kanıtlamaz. Ortam değişkenlerini kullanmayan uygulamalar tuzakları görmeyebilir. Yalnızca kutunun fiziksel klasörü izlenir. Alt işlemler örneklemeyle takip edilir. Sandboxie modunda çekirdek ETW ve DNS yakalama yoktur. PowerShell yalnızca yerleşik Windows modül dizinini kullanır. Hata sonrası FMXR_ kutularının kaldırıldığını kontrol edin.
3. İki seçenek de yoksa statik mod çalışır. Dosya doğrudan ana sistemde başlatılmaz. Durum göstergesi kurulum dosyalarının bulunduğunu gösterir. Başarısız oturumu elle kapatmak gerekebilir.

EXE, MSI, BAT ve PS1 için varsayılan izleme süresi 25 saniyedir. Etkileşimli mod konsola izin verir. Grafik kurulum pencereleri iki modda da görünebilir. Ağ kısıtları gözlemleri sınırlar. ETW kısa ömürlü işlemleri veya erişimleri kaçırabilir. Dosya sistemi izleyicisi ve anlık görüntüler ilgisiz etkinlikler içerebilir. Restart Manager tuzak dosya kilitlerini aralıklı olarak sorgular. Bağımsız NTFS denetimi yoktur. Zararlı yazılım konuk raporunu engelleyebilir veya değiştirebilir. Eksik telemetriyi güvenlik kanıtı olarak değerlendirmeyin.


## Canlı testler

Uygulamayı yayımladıktan sonra Sandboxie-Plus varsayılan klasöründe kuruluysa aşağıdaki komutlarla ek testleri çalıştırabilirsiniz. Testlerde Windows whoami aracı, geçici bir dosya, bekleyen bir alt işlem ve iptal senaryosu kullanılır.

```powershell
$agent = (Resolve-Path .\publish\agent\FmXRay.SandboxAgent.exe).Path
dotnet test tests/FmXRay.Tests -c Release "-p:SandboxieAgent=$agent"
```

İki aşamalı tarama için **İzole Kabin** seçin. Geçmiş sekmesi yalnızca açık penceredeki son 15 raporu bellekte tutar. Sadece son rapor dışa aktarılabilir veya canlı taramaya gönderilebilir.


