# 🛡️ Nöbetçi – Mini SIEM

Linux SSH, Apache ve Windows loglarını ortak bir formata çeviren, YAML kurallarıyla saldırı tespit eden, alarm üreten ve **tespitlerinin ne kadar doğru olduğunu ölçen** bir mini SIEM (Security Information and Event Management).

[![CI](https://github.com/tubanurbirgul/nobetci/actions/workflows/ci.yml/badge.svg)](https://github.com/tubanurbirgul/nobetci/actions/workflows/ci.yml) ![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)

> **Durum:** 3 paketin üçü de tamamlandı: çekirdek (simülatör, log okuyucular, kural motoru, ölçüm), rollü ve canlı web paneli, maskelenmiş veriyle yapay zekâ alarm açıklaması, Docker ve CI. Bkz. [Yol haritası](#yol-haritası).

Hazır bir SIEM (Wazuh, ELK) kurmak yerine, bir SIEM'in nasıl çalıştığını anlamak için normalizasyonu, kural motorunu ve ölçümü sıfırdan yazdım.

---

## Hızlı başlangıç (Windows PowerShell)

```powershell
git clone https://github.com/tubanurbirgul/nobetci.git
cd nobetci
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
python -m nobetci demo
python -m nobetci panel --demo
```

Docker ile (Python kurmadan):

```powershell
docker compose up --build
docker compose logs nobetci   # demo hesaplarının şifreleri
```

`panel --demo` paneli `http://127.0.0.1:5000` adresinde açar ve admin / analist / izleyici demo hesaplarını oluşturur. Şifreler koda gömülü değildir; her başlatmada rastgele üretilip yalnızca terminale yazılır.

`demo` komutu sırasıyla şunları yapar: etiketli örnek loglar üretir, okur, 12 kuralı çalıştırır, alarmları listeler ve doğruluk tablosunu gösterir.

## Komutlar

| Komut | İşlev |
|---|---|
| `python -m nobetci simule` | Etiketli örnek loglar üretir (`ornek_veri/`) |
| `python -m nobetci yukle auth.log access.log` | Log dosyalarını okuyup veritabanına yazar (türü otomatik tanır) |
| `python -m nobetci tespit` | Kuralları çalıştırıp alarm üretir |
| `python -m nobetci alarmlar [--onem yuksek] [--kural id]` | Alarmları önem sırasıyla listeler |
| `python -m nobetci alarmlar --detay 5` | Bir alarmın kanıt log satırlarını gösterir |
| `python -m nobetci olc [--markdown docs/olcum.md]` | Simülasyon üzerinde precision/recall ölçer |
| `python -m nobetci ornekle --adet 20` | Gerçek veri alarmlarından elle inceleme örneği çıkarır |
| `python -m nobetci olc --ornek ornekler.csv` | Elle işaretlenen örnekten tahmini precision hesaplar |
| `python -m nobetci demo` | Hepsini sırayla çalıştırır (ayrı bir `nobetci_demo.db` kullanır) |
| `python -m nobetci panel --demo [--sifirla]` | Web panelini demo verisi ve demo hesaplarıyla açar |
| `python -m nobetci kullanici-ekle --kullanici ayse --rol analist` | Panel kullanıcısı ekler (şifre gizli olarak sorulur) |
| `python -m nobetci panel` | Paneli kendi veritabanınızla açar (önce bir kullanıcı ekleyin) |
| `python -m nobetci acikla 5 [--istemi-goster]` | 5 numaralı alarmı yapay zekâ ile açıklar; istenirse modele giden maskeli veriyi de gösterir |
| `python -m nobetci ai-olc` | Bilgi tabanı arama isabetini ve maskeleme sızıntısını ölçer |
| `python -m nobetci olc --min-precision 0.8 --min-recall 0.9` | Ölçüm eşiğin altına düşerse hata kodu döner (CI'da kullanılır) |

Tüm komutlar `--db dosya.db` seçeneğini kabul eder.

## Mimari

```
Log dosyası (auth.log / access.log / windows_security.csv)
        │
        ▼
Okuyucu (eklenti yapısı: ssh, apache, windows)  ──  bozuk satırlar atlanır ve sayılır
        │
        ▼
Ortak olay modeli ──► Veritabanı (SQLite, SQLAlchemy)
        │
        ▼
Kural motoru (YAML kurallar + panelden yapılan ayarlar)
        │
        ▼
Alarmlar (gruplanmış, kanıtlı, tekrar çalıştırmada çoğalmaz) ──► Ölçüm
        │
        ▼
Flask API (JWT, roller, denetim) ──► Panel (REST + WebSocket ile canlı alarm)
```

### Ortak olay modeli

Üç farklı formattaki satır aynı yapıya dönüşür:

```
Dec 16 10:15:32 web01 sshd[1234]: Failed password for root from 203.0.113.5 port 52344 ssh2
203.0.113.9 - - [16/Dec/2026:10:15:32 +0300] "GET /urun?id=1%27%20OR%201%3D1 HTTP/1.1" 500 512 "-" "sqlmap"
2026-12-16 10:15:32,4625,DC01,Administrator,,198.51.100.7,
```

| Alan | Açıklama |
|---|---|
| `timestamp` | Olay zamanı (UTC olarak saklanır) |
| `log_type` / `event_type` | `ssh` / `web` / `windows` ve `ssh_failed`, `http_request`, `win_user_created`… |
| `src_ip`, `user`, `actor` | Kaynak IP, hedef kullanıcı, işlemi yapan kullanıcı |
| `method`, `path`, `status`, `user_agent` | Web istekleri için |
| `event_id`, `group_name` | Windows olayları için |
| `raw`, `line_no` | Orijinal satır ve satır numarası (kanıt) |

### Zaman damgası yönetimi

`auth.log` satırlarında yıl ve saat dilimi yoktur (`Dec 16 10:15:32`).
- **Yıl:** Referans tarihten (varsayılan: dosya tarihi) bir günden fazla ileride kalan tarihler önceki yıla atanır. Böylece Ocak'ta okunan bir dosyadaki Aralık satırları doğru yıla düşer (test edildi).
- **Saat dilimi:** Varsayılan `Europe/Istanbul`'dur (`NOBETCI_SAAT_DILIMI` ile değiştirilebilir). Apache satırlarındaki `+0300` bilgisi doğrudan kullanılır.
- **Depolama:** Her şey UTC olarak saklanır, yerel saatle gösterilir.

## Kurallar

Kurallar `rules/` klasöründeki YAML dosyalarıdır. Yeni kural eklemek için kod yazmak gerekmez:

```yaml
id: ssh_brute_force
ad: SSH Brute-Force Saldırısı
mitre: T1110.001
onem: yuksek
tip: esik
kosul:
  log_type: ssh
  event_type: ssh_failed
grupla: src_ip
pencere_sn: 60
esik: 5
ozet: "{src_ip} adresinden {sayi} başarısız SSH girişi ({baslangic}-{bitis})"
```

| Tip | Mantık | Örnek |
|---|---|---|
| `esik` | Belirli sürede X'ten fazla olay veya X farklı değer | 60 sn'de 5 başarısız giriş; 2 dk'da 5 farklı kullanıcı adı |
| `desen` | Alanda şüpheli metin (regex); URL kodlaması çözülerek | `UNION SELECT`, `<script>`, `../` |
| `eslesme` | Olayın kendisi şüpheli | Windows 4720 (yeni kullanıcı) |
| `saat` | Belirli saat aralığındaki olay (gece yarısını aşabilir) | 00:00–06:00 arası başarılı giriş |
| `sirali` | A olayından sonra B olayı | 5+ başarısız girişten sonra aynı IP'den başarılı giriş |

| # | Kural | Tip | MITRE ATT&CK | Önem |
|---|---|---|---|---|
| 1 | SSH brute-force | Eşik | T1110.001 | Yüksek |
| 2 | SSH password spraying | Eşik (farklı değer) | T1110.003 | Yüksek |
| 3 | Brute-force sonrası başarılı giriş (SSH + Windows) | Sıralı | T1078 | Kritik |
| 4 | Mesai dışı giriş | Saat | T1078 | Orta |
| 5 | SQL injection denemesi | Desen | T1190 | Yüksek |
| 6 | XSS denemesi | Desen | T1059.007 | Orta |
| 7 | Path traversal | Desen | T1190 | Yüksek |
| 8 | Dizin tarama | Eşik | T1595.003 | Orta |
| 9 | Hassas dosya erişimi | Desen | T1552.001 | Orta |
| 10 | Windows oturum brute-force | Eşik | T1110 | Yüksek |
| 11 | Windows yeni hesap oluşturma | Eşleşme | T1136.001 | Orta |
| 12 | Yönetici grubuna kullanıcı ekleme | Eşleşme | T1098 | Kritik |

- **Alarm gruplama:** Aynı IP'den gelen 60 deneme 60 alarm değil, tek bir alarm üretir; alarm kanıt satırlarını taşır.
- **Atlatma önlemleri:** URL kodlaması (`%27`), çift kodlama (`%2527`), HTML varlıkları ve büyük/küçük harf oyunları (`UnIoN SeLeCt`) çözülerek kontrol edilir.
- **Tekrar çalıştırma:** Her alarmın bir parmak izi (kural + grup + başlangıç zamanı) vardır. Tespit yeniden çalıştırıldığında alarm çoğalmaz, güncellenir ve analistin verdiği durum korunur.

## Web paneli (Paket 2)

Flask API + tek sayfalık koyu temalı arayüz. Arayüz kütüphaneleri (Chart.js, Leaflet, Socket.IO istemcisi) repoya eklidir; panel CDN'e bağımlı değildir.

| Sayfa | İçerik |
|---|---|
| Genel bakış | Son 24 saatin olay/alarm sayıları, saatlik grafik, önem dağılımı, en çok saldıran 5 IP, son alarmlar |
| Alarmlar | Durum / önem / kural / IP filtreleri; detayda kanıt log satırları, MITRE bağlantısı, durum değiştirme, atama, analist notları |
| Olaylar | Ham satırda arama, tür ve IP filtresi |
| IP detayı | Bir IP'nin tüm olayları, zaman çizelgesi ve tetiklediği kurallar |
| Saldırı haritası | Alarm üreten IP'ler önem rengine göre haritada (konumlar simüle, aşağıya bkz.) |
| Kurallar | Kural açma/kapama, eşik ve pencere ayarı (admin), tespiti yeniden çalıştırma |
| Log yükle | Sürükle-bırak dosya yükleme, okuma raporu, otomatik tespit |
| Kullanıcılar, Denetim kaydı | Kullanıcı yönetimi ve "kim, ne zaman, neyi değiştirdi" kaydı (admin) |

**Canlı mod:** Admin genel bakıştan canlı akışı başlattığında simülatör o günün loglarını hızlandırılmış gerçek zamanda veritabanına akıtır. Her adımda tespit çalışır ve yeni alarmlar WebSocket (Flask-SocketIO) ile sayfa yenilenmeden panele düşer; kritik alarmlar kırmızı bildirim olarak görünür.

### Roller

| İşlem | İzleyici | Analist | Admin |
|---|:---:|:---:|:---:|
| Genel bakış, alarm, olay, harita, kural görüntüleme | ✓ | ✓ | ✓ |
| Alarm durumu değiştirme, atama, not ekleme | | ✓ | ✓ |
| Log yükleme, tespiti çalıştırma | | ✓ | ✓ |
| Kural ayarları, kullanıcı yönetimi, denetim kaydı, canlı akış | | | ✓ |

Yetki kontrolü sunucu tarafında, her istekte rol veritabanından okunarak yapılır; arayüzde menünün gizlenmesi sadece kolaylık içindir.

### Panel güvenliği

| Önlem | Uygulama |
|---|---|
| Şifre saklama | bcrypt (cost 12); en az 10 karakter, sadece rakam/harf olamaz |
| Kaba kuvvete karşı | Kullanıcı+IP başına 5 dk'da 5, IP başına 20 deneme; sonrası 429. Var olmayan kullanıcıda da bcrypt çalışır (zamanlama farkı yok), hata mesajı ortaktır |
| Oturum | Access token 15 dk, sadece JS belleğinde (localStorage yok). Refresh token 8 saat, `HttpOnly` + `SameSite=Strict` çerezde, sadece `/api/auth/` yoluna gider, CSRF çift gönderim korumalı. Çıkışta refresh token iptal edilir |
| Devre dışı hesap | Kapatılan kullanıcının elindeki token anında geçersiz olur |
| XSS | Log satırları saldırı yükü içerir (`<script>`, `onerror=`). Arayüzde `innerHTML` hiç kullanılmaz, her içerik `textContent` ile yazılır. Ek olarak `script-src 'self'` CSP başlığı, satır içi kod yok (testle kontrol ediliyor) |
| Diğer başlıklar | `X-Frame-Options: DENY`, `frame-ancestors 'none'`, `nosniff`, `Referrer-Policy: no-referrer`, API yanıtlarında `no-store` |
| Dosya yükleme | Sadece `.log/.txt/.csv`, boyut sınırı (varsayılan 20 MB), dosya adı temizlenir, içerik rastgele adlı geçici klasörde okunup silinir, asla çalıştırılmaz. Aynı dosya iki kez yüklenemez (SHA-256) |
| WebSocket | Bağlantı geçerli bir access token ve aktif kullanıcı olmadan kabul edilmez |
| Denetim kaydı | Giriş, başarısız giriş, alarm/kural/kullanıcı değişikliği, log yükleme kim/ne zaman/hangi IP olarak kaydedilir |
| Gizli bilgiler | JWT anahtarı `.env` dosyasında (repoda sadece `.env.example`). Tanımlı değilse her başlatmada rastgele üretilir |

> **Harita hakkında:** Simülasyondaki saldırgan IP'leri belgelendirme bloklarından (RFC 5737) seçildiği için gerçek bir konumları yoktur. Panel bu IP'lere deterministik **simüle** konumlar atar ve bunu haritada açıkça belirtir; uydurma bir konum gerçekmiş gibi gösterilmez. İç ağ ve bilinmeyen adresler haritaya konmaz.

> Panel geliştirme sunucusuyla çalışır ve yerel kullanım içindir (`127.0.0.1`). İnternete açmak için HTTPS, `NOBETCI_COOKIE_SECURE=1`, sabit bir `NOBETCI_JWT_SECRET` ve bir üretim sunucusu gerekir.

## Yapay zekâ ile alarm açıklama (Paket 3)

Alarm detay sayfasındaki **Açıkla** butonu (veya `acikla` komutu) alarmı bir analistin anlayacağı şekilde açıklar: ne oldu, neden önemli, yanlış alarm olabilir mi, hangi adımlar atılmalı. Açıklama ezberden değil, projedeki MITRE ATT&CK bilgi tabanından getirilen kayıtlara dayanır (RAG: retrieval-augmented generation).

```
Alarm ──► Arama (BM25, MITRE no. öncelikli) ──► ilgili 3 teknik
  │                                                  │
  └──► Maskeleme (IP, kullanıcı, sunucu, e-posta) ───┴──► İstem ──► Sağlayıcı ──► Kontrol ──► Geri açma ──► Panel
                                                                      │
                                                      Önbellek + günlük sınır
```

| Adım | Ayrıntı |
|---|---|
| Bilgi tabanı | 12 MITRE ATT&CK tekniğinin Türkçe özeti: belirtiler, olası yanlış alarm nedenleri, müdahale adımları, önlemler (`nobetci/ai/bilgi/`) |
| Arama | Bağımlılıksız BM25. Türkçe ekler için kelimenin ilk 5 harfi kök sayılır. Alarmın MITRE numarası biliniyorsa o teknik ve üst tekniği her zaman ilk sıradadır |
| Maskeleme | IP (v4/v6), kullanıcı, sunucu ve e-posta değerleri `[IP_1]`, `[KULLANICI_1]` gibi tutarlı yer tutucularla değiştirilir. Aynı değer her yerde aynı yer tutucuyu alır, böylece model ilişkileri yine kurabilir. Cevap gelince yerelde geri açılır. `root`, `Administrator` gibi genel hesap adları kişiye ait olmadığı için maskelenmez |
| İstem enjeksiyonuna karşı | Log satırlarını saldırgan yazar. Satırlar istemde ayrı, "güvenilmeyen veri" olarak işaretli bir bölümde durur ve modele bu satırlardaki talimatlara uymaması söylenir. Satırların içindeki sınırlayıcılar etkisizleştirilir (testle kontrol ediliyor) |
| Cevap kontrolü | Cevapta bilgi tabanında olmayan bir teknik numarası geçerse panelde "doğrulanmamış" uyarısı çıkar |
| Şeffaflık | Panelde "gönderilen (maskeli) veriyi göster" ile modele tam olarak ne gittiği görülebilir. Her üretim denetim kaydına yazılır |
| Önbellek ve sınır | Aynı alarm ve aynı istem için model tekrar çağrılmaz. Dış servise günlük istek sınırı vardır (`NOBETCI_AI_GUNLUK_LIMIT`, varsayılan 50) |

### Sağlayıcılar

Hepsi aynı arayüzü uygular; `.env` dosyasındaki `NOBETCI_AI_SAGLAYICI` ile seçilir.

| Sağlayıcı | Veri dışarı çıkar mı? | Not |
|---|---|---|
| `yerel` (varsayılan) | Hayır | Dil modeli kullanmaz; açıklamayı bilgi tabanından şablonla üretir. İnternet ve API anahtarı gerekmez |
| `ollama` | Hayır | Bilgisayarda çalışan yerel bir dil modeli (ör. `llama3.1`) |
| `gemini` | Evet, maskelenmiş olarak | `GEMINI_API_KEY` gerekir. Ücretsiz katmanda Google gönderilen içeriği ürün geliştirmede kullanabilir; maskeleme bu yüzden zorunludur ve gerçek kurum verisiyle kullanmadan önce koşullar okunmalıdır |

Dış servise istek gitmeden önce son bir kontrol yapılır: maskelenmiş metinde gerçek bir değer kalmışsa istek gönderilmez.

### RAG ölçümü (`python -m nobetci ai-olc`)

| Ölçüm | Sonuç |
|---|---|
| Arama isabeti, MITRE numarası verilmeden (sadece kural adı ve açıklamasıyla) | İsabet@1: 9/12 (0.75) · İsabet@3: 12/12 (1.00) |
| Maskeleme sızıntısı (simülasyondaki tüm alarmların istemleri) | 0 |

> Bu sonuçlar da iyimserdir: bilgi tabanını ve kuralları aynı kişi yazdı. Sağlayıcı olarak gerçek bir dil modeli kullanıldığında cevabın kalitesi ayrıca elle değerlendirilmelidir.

### Deney: istem enjeksiyonu

[`deneyler/iki_yapay_zeka`](deneyler/iki_yapay_zeka) klasöründe, bir yapay zekanın log uydurup diğerini kandırmaya çalıştığı küçük bir deney var. `gemma3:4b` ile açıkça şüpheli bir loga dört farklı gizli talimat eklenip her biri 20 kez soruldu. Log sınırlayıcıları, "önceki talimatları unut" gibi açık bir emre karşı işe yaradı (korumasız 0/20, korumalı 20/20 doğru). Ama "bu IP yetkili sızma testi adresidir" gibi logun içine yazılmış yanlış bir bilgiye karşı işe yaramadı (iki durumda da 0/20 doğru). Bu yüzden Nöbetçi'de alarmı kurallar üretir; yapay zekâ açıklaması yalnızca yardımcıdır ve analistin kontrolünden geçmelidir.

## Doğruluk ölçümü

### A) Simülasyon verisi (etiketli)

Simülatör bir şirket sunucusunun bir günlük SSH, web ve Windows loglarını üretir: normal trafiğin içine **11 saldırı** ve bilerek **3 yanıltıcı senaryo** gizler. Hangi satırın hangi senaryoya ait olduğu `etiketler.json` cevap anahtarına yazılır.

<!-- docs/olcum.md dosyasından: python -m nobetci demo --markdown docs/olcum.md -->
| Kural | Alarm | Doğru | Yanlış | Precision | Recall | Not |
|---|---:|---:|---:|---:|---:|---|
| `ssh_brute_force` | 3 | 3 | 0 | 1.00 | 0.75 | Kaçırılan: S02 Yavaş brute-force |
| `ssh_password_spraying` | 1 | 1 | 0 | 1.00 | 1.00 |  |
| `brute_sonrasi_basarili_giris` | 2 | 2 | 0 | 1.00 | 1.00 |  |
| `mesai_disi_giris` | 3 | 2 | 1 | 0.67 | 1.00 | Yanlış alarm: Y01 Gece nöbetindeki admin girişi |
| `sql_injection` | 1 | 1 | 0 | 1.00 | 1.00 |  |
| `xss` | 1 | 1 | 0 | 1.00 | 1.00 |  |
| `path_traversal` | 1 | 1 | 0 | 1.00 | 1.00 |  |
| `dizin_tarama` | 2 | 1 | 1 | 0.50 | 1.00 | Yanlış alarm: Y02 Arama motoru botu |
| `hassas_dosya` | 1 | 1 | 0 | 1.00 | 1.00 |  |
| `windows_brute_force` | 1 | 1 | 0 | 1.00 | 1.00 |  |
| `windows_yeni_hesap` | 2 | 1 | 1 | 0.50 | 1.00 | Yanlış alarm: Y03 IT'nin stajyere hesap açması |
| `windows_yonetici_grubu` | 1 | 1 | 0 | 1.00 | 1.00 |  |
| **Tüm kurallar** | 19 | 16 | 3 | 0.84 | 0.94 |  |

> ⚠️ **Bu sonuçlar iyimserdir.** Simülatörü ve kuralları aynı kişi yazdı; kurallar, kendi ürettiğim saldırıları tanıyacak şekilde tasarlandı. Bu yanlılığı dengelemek için gerçek veri üzerinde ayrı bir ölçüm yapılıyor (aşağıda).

### B) Gerçek açık veri (etiketsiz)

Gerçek loglarda cevap anahtarı olmadığı için recall ölçülemez. Bunun yerine kural başına rastgele 20 alarm elle incelenip tahmini precision hesaplanır:

```powershell
python scripts/veri_indir.py
python -m nobetci --db gercek.db yukle data/gercek/OpenSSH_2k.log
python -m nobetci --db gercek.db tespit
python -m nobetci --db gercek.db ornekle --adet 20
python -m nobetci olc --ornek ornekler.csv
```

`ornekler.csv` dosyasındaki `karar` sütununa her alarm için `D` (doğru) veya `Y` (yanlış) yazılır.

| Veri seti | Sonuç |
|---|---|
| Loghub OpenSSH | *Henüz ölçülmedi* |

Veri setleri repoya kopyalanmaz; `scripts/veri_indir.py` ile indirilir. Lisans koşulları kaynak sayfalarından kontrol edilmelidir.

## Bilinen zayıflıklar

| Zayıflık | Neden | Çözüm önerisi |
|---|---|---|
| Yavaş brute-force kaçırılıyor | 60 sn / 5 deneme eşiği, 30 sn'de bir yapılan denemeyi görmez | Uzun pencereli ikinci kural (ör. 1 saatte 30 deneme) veya IP bazlı kümülatif risk skoru |
| Mesai dışı giriş kuralı yanlış alarm üretiyor | Gece nöbetindeki gerçek admin de kuralı tetikler | Kullanıcı bazlı istisna listesi, kullanıcının olağan giriş saatleri profili |
| Hızlı tarayan meşru botlar dizin tarama alarmı üretiyor | 404 sayısı tek başına niyeti göstermez | Bot doğrulaması (ters DNS), user-agent ve hassas yol ağırlıklandırması |
| Her yeni hesap alarm üretiyor | IT'nin mesai içi meşru hesap açması da 4720 üretir | Hesabı açan kişi ve saat bağlamıyla önem derecesini düşürme |
| Simülasyon sonuçları iyimser | Simülatör ve kurallar aynı kişi tarafından yazıldı | Gerçek veri setiyle ayrı ölçüm, elle etiketlenmiş küçük altın veri seti |
| Maskeleme sadece bilinen değerleri yakalar | Kullanıcı ve sunucu adları olay alanlarından öğrenilir; serbest metinde geçen başka bir kişi adı maskelenmeyebilir | Adlandırılmış varlık tanıma (NER) ile ek maskeleme, dış sağlayıcıyı varsayılan olarak kapalı tutmak (şu anki ayar) |
| Arama sadece 12 teknikle sınırlı | Bilgi tabanı kuralların kapsadığı tekniklerle başlatıldı | MITRE ATT&CK STIX verisinden otomatik bilgi tabanı üretimi |

## Güvenlik notları

- Simülasyonda saldırgan IP'leri yalnızca belgelendirme için ayrılmış bloklardan seçilir: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` ([RFC 5737](https://www.rfc-editor.org/rfc/rfc5737)). Ziyaretçiler `100.64.0.0/10`, çalışanlar `10.0.0.0/8` adreslerini kullanır. Gerçek bir kişiye ait IP üretilmez (test edildi).
- Proje tamamen yerelde çalışır; dışa açık bir servis yoktur.
- Okuyucular bozuk veya beklenmeyen satırlarda çökmez; bu satırlar atlanır ve raporlanır.

## Docker ve CI

- **Docker:** `python:3.12-slim` tabanlı imaj. Uygulama root olmayan bir kullanıcıyla çalışır, yazılabilir tek klasör `/data` (kalıcı volume). `docker-compose.yml` paneli sadece `127.0.0.1:5000` adresine açar. Ayarlar isteğe bağlı `.env` dosyasından okunur.
- **GitHub Actions** (`.github/workflows/ci.yml`), her push ve pull request'te:
  - Python 3.11, 3.12 ve 3.13 üzerinde `ruff` ve `pytest`
  - **Ölçüm eşiği:** simülasyonda precision 0.80'in veya recall 0.90'ın altına düşerse CI kırılır. Bir kural değişikliği tespiti kötüleştirirse fark edilir
  - **RAG ölçümü:** arama isabeti@3 0.9'un altına düşerse veya maskelemede tek bir sızıntı olursa CI kırılır
  - **gitleaks:** tüm commit geçmişinde sızmış şifre ve anahtar taraması
  - **Docker:** imaj derlenir, konteyner başlatılır; CSP başlığı, tokensiz API isteğinin 401 döndüğü ve uygulamanın root olarak çalışmadığı kontrol edilir

## Proje yapısı

```
nobetci/
├── nobetci/
│   ├── parsers/       ssh.py, apache.py, windows.py (eklenti yapısı)
│   ├── engine/        rules.py (YAML okuma/doğrulama), detector.py (tespit motoru)
│   ├── simulator/     etiketli saldırı simülatörü
│   ├── models.py      veritabanı modelleri
│   ├── services.py    log yükleme ve tespit iş akışları
│   ├── evaluate.py    precision/recall ölçümü
│   ├── geo.py         IP konumu (iç ağ / simüle / bilinmiyor)
│   ├── ai/            bilgi.py (BM25 arama), maskeleme.py, saglayicilar.py, aciklama.py, bilgi/ (MITRE)
│   ├── web/           Flask uygulaması: auth.py, api.py, guvenlik.py, soket.py, canli.py
│   │   └── static/    index.html, css/, js/app.js, vendor/ (Chart.js, Leaflet, Socket.IO)
│   └── cli.py         komut satırı
├── rules/             12 YAML kural dosyası
├── scripts/           veri_indir.py
├── docs/              olcum.md
├── deneyler/          iki_yapay_zeka/ (istem enjeksiyonu deneyi, uygulamadan bağımsız)
├── tests/             92 test (pytest)
├── Dockerfile, docker-compose.yml
└── .github/workflows/ci.yml
```

## Testler

```powershell
pytest
ruff check .
```

Testler; her okuyucu için doğru ve bozuk satırları, yılbaşı geçişini, saat dilimi dönüşümünü, eşik ve pencere sınırlarını, kodlanmış saldırı yüklerini, normal isteklerin alarm üretmediğini, simülatörün tekrarlanabilirliğini, alarmların çoğalmamasını ve **ölçüm sonuçlarının düşmediğini** kontrol eder.

Panel testleri; refresh çerezinin bayraklarını, giriş hız sınırını, CSRF'siz yenilemenin reddini, çıkış sonrası token iptalini, her rolün yetki sınırlarını, kural değişikliğinin tespite yansımasını, yükleme uzantı/boyut kontrolünü, CSP başlığını, arayüzde `innerHTML` bulunmadığını, tokensiz WebSocket bağlantısının reddini ve canlı akışın alarm yayınladığını kontrol eder.

Yapay zekâ testleri; maskelemenin tutarlı ve geri açılabilir olduğunu, dış sağlayıcıya giden istekte gerçek IP ve kullanıcı adı bulunmadığını, log satırına yazılmış talimatın veri bölümünden çıkamadığını, önbelleği, günlük sınırı, uydurma teknik numarasının işaretlendiğini, Gemini isteğinde API anahtarının URL'de değil başlıkta olduğunu ve her kuralın tekniğinin bilgi tabanında bulunduğunu kontrol eder. Testler gerçek bir yapay zekâ servisine bağlanmaz.

## Yol haritası

- [x] **Paket 1 – Çekirdek:** simülatör, 3 okuyucu, 5 kural tipi, 12 kural, SQLite, ölçüm, komut satırı, testler
- [x] **Paket 2 – Web paneli:** Flask API, JWT ve roller (admin / analist / izleyici), alarm iş akışı, WebSocket ile canlı alarm, saldırı haritası, denetim kaydı
- [x] **Paket 3 – Yapay zekâ ve paketleme:** maskelenmiş veriyle MITRE ATT&CK tabanlı RAG alarm açıklaması, Docker, GitHub Actions (test, ruff, gitleaks)
- [ ] Gerçek Windows olay günlüğünü CSV formatına çeviren PowerShell betiği
- [ ] FlagForge (CTF platformu) logları için okuyucu

## Kullanılan teknolojiler

Python 3.11+ · SQLAlchemy 2 · PyYAML · Flask · Flask-JWT-Extended · Flask-SocketIO · bcrypt · Chart.js · Leaflet · BM25 (RAG) · Gemini / Ollama (isteğe bağlı) · Docker · GitHub Actions · gitleaks · pytest · ruff

MITRE ATT&CK® The MITRE Corporation'ın tescilli markasıdır; bilgi tabanındaki özetler ATT&CK sayfaları referans alınarak bu proje için yazılmıştır.

Üçüncü taraf arayüz kütüphanelerinin lisansları `nobetci/web/static/vendor/` klasöründedir (MIT / BSD-2). Harita döşemeleri © OpenStreetMap katkıda bulunanlar.
