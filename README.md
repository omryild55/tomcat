# Apache Tomcat Yönetim Paneli Güvenlik Denetim ve Sıkılaştırma Paketi (TomcatSec)

**Ağ ve Bilgi Güvenliği Proje Teslimi** · Ömer Yıldırım (`254410108`) · Kastamonu Üniversitesi, Bilgisayar Mühendisliği  
**Ders Sorumlusu:** Ahmet Nusret Özalp

> **Amaç:** Yerel Apache Tomcat kurulumlarında yönetim arayüzüne (`Manager App`) yönelik gereksiz erişimleri engellemek; rol tanımları, varsayılan hesap/parola politikaları ve bilgi sızıntılarını denetleyerek sıkılaştırmak; bu süreçleri çevrimdışı Web Konsolu, CLI aracı, Sigma log analizi ve birim testleriyle doğrulanabilir hâle getirmek.

Bu depo dört ana bileşenden oluşur:

1. **Yapılandırma Denetim Motoru (`src/tomcatsec/auditor.py`, `tomcat_audit.py`):** `conf/tomcat-users.xml`, `webapps/manager/META-INF/context.xml`, `conf/server.xml` ve `webapps/` dizinini `TC-01`–`TC-05` statik güvenlik kurallarıyla tarar; isteğe bağlı `--http-check` (`TC-06`) ile canlı HTTP `200 / 403 / 404` yanıtlarını, boş `Server` başlığını ve hata sayfası sızıntılarını doğrular.
2. **Yedekli Sıkılaştırma ve Diff Motoru (`src/tomcatsec/hardener.py`):** Zafiyetli yapılandırmaları `dry-run` modunda analiz ederek tam sıkılaştırma planı üretir; uygulama modunda tarihli XML (`security-backup-*`) ve uygulama (`disabled-webapps-*`) yedeklerini oluşturarak en az yetki ve `localhost` kısıtlamasını otomatik uygular.
3. **Erişim Logu Analizi ve Sigma Tespit Kuralları (`src/tomcatsec/log_analyzer.py`, `sigma/`):** Tomcat erişim kayıtlarını (`localhost_access_log`) ayrıştırarak `tomcat_mgr_login` kaba kuvvet denemelerini (`SIGMA-TOMCAT-001`), yerel ağdan `403` ile engellenen yetkisiz erişimleri (`SIGMA-TOMCAT-002`) ve `tomcat_mgr_upload` WAR dağıtım girişimlerini (`SIGMA-TOMCAT-003`) tespit eder.
4. **Canlı Web Güvenlik Denetim Konsolu (`web_app.py`, `web/`, `src/tomcatsec/tomcat_runner.py`, `start_web.bat`):** Python 3 standart kütüphanesi üzerinde sıfır dış bağımlılıkla çalışan yerel web arayüzünde (`http://127.0.0.1:8090`) tek tıkla Tomcat başlatma/durdurma, **Güvenli Ağ (`127.0.0.1` → 200 OK) ve Yasaklı Ağ (`172.x.x.x` → 403 Access Denied) yan yana canlı `<iframe>` önizleme**, etkileşimli denetim, Önce/Sonra XML karşılaştırması, log/Sigma analizi, canlı `unittest` koşumu ve HTML/JSON rapor indirme imkânı sunar.

📄 **Ayrıntılı Proje Raporu:** `Apache_Tomcat_Yonetim_Paneli_Guvenlik_Raporu.docx`

---

## Hızlı Başlangıç

Yalnızca **Python 3.10+** yeterlidir; çalışma zamanı ek paket kurulumu gerektirmez. Depoda parolası maskelenmiş **Önce / Sonra** profilleri (`configs/`), örnek saldırı logu (`data/sample_access.log`) ve Sigma kuralları (`sigma/`) hazır bulunduğu için herhangi bir bilgisayarda doğrudan çalıştırılabilir.

```bash
git clone https://github.com/omryild55/Tomcat_Yonetim_Paneli_Guvenligi.git
cd Tomcat_Yonetim_Paneli_Guvenligi

# 1. Seçenek (Önerilen): Web Güvenlik Denetim Konsolunu başlatma
python web_app.py
# Windows için tek tıkla başlatma: start_web.bat

# 2. Seçenek: Komut satırından (CLI) Önce / Sonra karşılaştırmalı denetim
python tomcat_audit.py --profile configs/before
python tomcat_audit.py --profile configs/after
# Windows için tek tıkla CLI denetimi: run_audit.bat
```

Web sunucusu ayağa kalktığında arayüze tarayıcı üzerinden erişilebilir:
* **Web Güvenlik Denetim Konsolu:** `http://127.0.0.1:8090`

Canlı yerel Apache Tomcat kurulumunu (`C:\xampp\tomcat`) HTTP doğrulamasıyla denetlemek veya tüm birim testlerini çalıştırmak için:

```bash
python tomcat_audit.py --tomcat-dir C:\xampp\tomcat --http-check --lan-ip 172.24.80.1
python -m unittest discover -s tests -v
```

---

## Deneysel Sonuçlar ve Doğrulama

### 1. Saldırı–Savunma Eşleştirme Matrisi

| Saldırı Aşaması / Aracı | Hedeflenen Zafiyet | Uygulanan Savunma Önlemi | Doğrulanan Etki |
| :--- | :--- | :--- | :--- |
| **Servis & Sürüm Keşfi (`nmap -sV`)** | HTTP `Server` başlığı ve hata sayfası sürüm ifşası | `Connector server=""` + `ErrorReportValve` (`showReport/showServerInfo=false`) | Sürüm ve stack trace bilgisi gizlendi |
| **Ağdan Panel Erişimi (`/manager/html`)** | Yönetim arayüzünün yerel ağa/dış IP'lere açık olması | `RemoteAddrValve` (`127\.0\.0\.1\|::1\|0:0:0:0:0:0:0:1`) | Yerel ağ IP'si **HTTP 403** ile engellendi |
| **Parola Kırma (`tomcat_mgr_login`)** | Varsayılan `tomcat:tomcat` parolası ve kilitsiz giriş | 28 karakter karmaşık parola + `LockOutRealm` koruması | Kaba kuvvet engellendi, hesap kilidi etkin |
| **WAR Yükleme (`tomcat_mgr_upload`)** | `manager-script` / `admin-gui` aşırı yetkileri | Yalnız `manager-gui` bırakıldı; `examples`, `docs`, `host-manager` taşındı | Otomatik WAR dağıtım yüzeyi kapatıldı |

### 2. Canlı HTTP Erişim ve Bilgi Sızıntısı Testleri (`C:\xampp\tomcat`)

| Kontrol İsteği | Beklenen | Gerçekleşen | Değerlendirme |
| :--- | :---: | :---: | :--- |
| `http://127.0.0.1:8080/manager/html` (kimlik doğrulamalı) | `200` | **200 OK** | Yönetici hesabı yalnızca yerel erişimde çalıştı |
| `http://127.0.0.1:8080/examples` | `404` | **404** | Örnek uygulama `webapps/` dışına taşındı |
| `http://127.0.0.1:8080/host-manager/html` | `404` | **404** | Kullanılmayan Host Manager devre dışı bırakıldı |
| `http://172.24.80.1:8080/manager/html` (yerel ağ IP'si) | `403` | **403** | `RemoteAddrValve` ağ arayüzü erişimini reddetti |
| Manager yanıtındaki HTTP `Server` başlığı | Boş | **Yok / Boş** | Sunucu sürüm başlığı gönderilmedi |
| Bilinmeyen yol hata sayfası (`404` gövde analizi) | Temiz | **404 · Sızıntı: False** | Tomcat sürümü veya stack trace görülmedi |

### 3. Otomatik Denetim, Sigma Log Analizi ve Birim Testi Özeti

```text
[+] Statik Yapılandırma Denetimi (tomcat_audit.py)
    Önce  (configs/before) -> 0 / 5 GEÇTİ  |  Kalan: 5  |  Genel Risk Düzeyi: YÜKSEK
    Sonra (configs/after)  -> 5 / 5 GEÇTİ  |  Kalan: 0  |  Genel Risk Düzeyi: DÜŞÜK
[+] Log Analizi & Sigma Kuralları (data/sample_access.log)
    Tetiklenen Kurallar    -> SIGMA-TOMCAT-001 (Brute-Force), SIGMA-TOMCAT-002 (403 IP), SIGMA-TOMCAT-003 (WAR Deploy)
[+] Otomatik Doğrulama (unittest & Web API)
    Birim Testleri         -> 5 / 5 OK (0,029 sn — geçici dizinde 0/5 -> 5/5 sıkılaştırma dahil)
    Web Konsolu API        -> 11 / 11 uç nokta 200 OK (denetim, XML diff, dry-run, log/Sigma, testler, HTML dışa aktarım)
```

---

## Sistem Mimarisi

```text
┌─────────────────────────┐     ┌─────────────────────────┐     ┌─────────────────────────┐
│ 1. Yapılandırma & Veri  │     │ 2. Çekirdek Motor       │     │ 3. Tespit & Raporlama   │
│ • configs/before|after  │────▶│ • auditor.py (TC-01..06)│────▶│ • log_analyzer.py       │
│ • C:\xampp\tomcat       │     │ • hardener.py (dry-run) │     │ • sigma/*.yml (3 kural) │
│ • sample_access.log     │     │ • policy.json           │     │ • reporter.py (HTML/MD) │
└─────────────────────────┘     └─────────────────────────┘     └────────────┬────────────┘
                                                                             │
┌────────────────────────────────────────────────────────────────────────────▼────────────┐
│ 4. Web Güvenlik Denetim Konsolu & Doğrulama Katmanı (http://127.0.0.1:8090)             │
│ • web_server.py (stdlib HTTP/REST)  • web/ (HTML/CSS/JS)  • tests/ (5 unittest)         │
│ • Tek tıkla Önce/Sonra denetim, XML Diff, Sigma uyarısı ve HTML/JSON rapor indirme      │
└─────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## Dizin Yapısı

```text
Tomcat_Yonetim_Paneli_Guvenligi/
├── web_app.py                                           # Web Güvenlik Denetim Konsolu başlatıcısı
├── start_web.bat                                        # Windows tek tıkla Web Konsolu başlatıcısı
├── tomcat_audit.py                                      # Komut satırı (CLI) güvenlik denetim aracı
├── run_audit.bat                                        # Windows tek tıkla CLI karşılaştırma betiği
├── src/tomcatsec/
│   ├── auditor.py                                       # TC-01..TC-06 yapılandırma ve canlı HTTP denetim motoru
│   ├── hardener.py                                      # Yedekli dry-run / apply sıkılaştırma motoru
│   ├── log_analyzer.py                                  # Tomcat access log saldırı tespit motoru
│   ├── reporter.py                                      # JSON, Markdown ve HTML rapor üreticisi
│   ├── tomcat_runner.py                                 # Yerel Tomcat başlat/durdur ve çift ağ canlı önizleme motoru
│   └── web_server.py                                    # Yerel HTTP + REST API sunucusu
├── web/                                                 # Çevrimdışı tarayıcı arayüzü (index.html, style.css, app.js)
├── configs/
│   ├── before/                                          # Zafiyetli (önce) örnek yapılandırma (parolalar maskeli)
│   ├── after/                                           # Sıkılaştırılmış (sonra) yapılandırma (parolalar maskeli)
│   └── policy.json                                      # Güvenlik temel çizgisi politikası
├── data/
│   └── sample_access.log                                # Örnek Tomcat erişim logu (401 brute-force + 403 + WAR deploy)
├── sigma/                                               # Sigma YAML tespit kuralları (SIGMA-TOMCAT-001..003)
├── tests/                                               # Otomatik birim testleri (test_auditor, test_hardener, test_log_analyzer)
├── output/                                              # Örnek üretilmiş JSON ve HTML denetim raporları
├── screenshots/                                         # Canlı doğrulama ekran görüntüleri (200 OK, 403, denetim çıktısı)
├── requirements.txt                                     # Bağımlılık bilgisi (çalışma zamanı: saf Python 3)
├── LICENSE                                              # MIT Lisansı
└── Apache_Tomcat_Yonetim_Paneli_Guvenlik_Raporu.docx    # Tez formatında kapsamlı proje teslim raporu
```

---

## Notlar ve Kısıtlar

* **Destek Sonu (EOL) Sürüm Uyarısı:** Denetlenen yerel XAMPP kurulumu **Apache Tomcat 8.5.96** sürümünü kullanmaktadır. Tomcat 8.5.x dalının desteği 31 Mart 2024 tarihinde sona erdiğinden yapılandırma sıkılaştırması güvenlik yamalarının yerini tutmaz; üretim ortamı için desteklenen Tomcat 9.x / 10.1.x / 11.x dalına geçiş planlanmalıdır.
* **Parola Gizliliği ve Geri Alma:** Depodaki tüm yapılandırma örneklerinde parolalar maskelenmiştir. Gerçek yerel ortamda yapılan değişiklikler `security-backup-*` ve `disabled-webapps-*` yedek klasörleri üzerinden geri alınabilir.
* **Sıfır Dış Bağımlılık:** Web Konsolu, CLI denetim aracı, Sigma log analizi ve birim testleri yalnızca Python 3 standart kütüphanesini kullanır ve internet bağlantısı olmadan çalışır.
