"""Etiketli saldırı simülatörü.

Bir şirket sunucusunun bir günlük loglarını üretir: normal kullanıcı trafiğinin içine
saldırılar ve bilerek "yanıltıcı" (saldırı olmayan ama alarm üretebilecek) olaylar gizler.
Her satırın hangi senaryoya ait olduğu `etiketler.json` dosyasına cevap anahtarı olarak yazılır.

Güvenlik: Saldırgan ve dış IP'ler yalnızca belgelendirme için ayrılmış bloklardan seçilir
(RFC 5737: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24). Ziyaretçiler RFC 6598
(100.64.0.0/10), çalışanlar özel ağ (10.0.0.0/8) adreslerini kullanır. Gerçek bir kişiye ait
IP adresi üretilmez.

Tekrarlanabilirlik: Aynı seed ve tarih her zaman birebir aynı dosyaları üretir.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import random
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from pathlib import Path
from urllib.parse import quote_plus
from zoneinfo import ZoneInfo

AYLAR = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

AUTH, ACCESS, WINDOWS = "auth.log", "access.log", "windows_security.csv"
WIN_BASLIK = ["TimeCreated", "EventID", "Computer", "TargetUserName", "SubjectUserName",
              "IpAddress", "GroupName"]

TARAYICILAR = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) "
    "Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Linux; Android 14; SM-A546B) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0 Mobile Safari/537.36",
]
CALISANLAR = ["ayse", "mehmet", "zeynep", "can", "elif", "burak", "deniz", "selin"]
ARAMALAR = ["telefon kılıfı", "kablosuz kulaklık", "şarj aleti", "laptop çantası",
            "akıllı saat", "powerbank"]
KATEGORILER = ["elektronik", "aksesuar", "bilgisayar", "ev-ve-yasam", "kampanyalar"]
KIRIK_LINKLER = ["/kampanya-2025", "/img/eski-logo.png", "/urunler/eski-katalog.pdf",
                 "/favicon-old.ico"]
TARAMA_KELIMELERI = [
    "admin", "login", "images", "css", "js", "api", "uploads", "static", "test", "dev", "old",
    "new", "tmp", "temp", "files", "docs", "download", "downloads", "include", "includes", "lib",
    "src", "data", "db", "private", "public", "cgi-bin", "bin", "scripts", "assets", "media",
    "panel", "dashboard", "user", "users", "account", "accounts", "members", "portal",
    "server-status", "console", "manager", "shop", "store", "cart", "checkout", "blog", "news",
    "forum", "support", "help", "contact", "about", "search", "info", "status", "health",
    "metrics", "debug", "beta", "staging", "v1", "v2", "graphql", "rest", "service", "services",
    "mail", "webmail", "cpanel", "config", "setup", "install", "cache", "logs", "log", "report",
    "reports", "stats", "archive",
]


@dataclass
class Senaryo:
    id: str
    tur: str  # "saldiri" veya "yaniltici"
    ad: str
    beklenen_kurallar: list[str]
    aciklama: str = ""
    satirlar: dict[str, list[int]] = field(default_factory=dict)


@dataclass
class _Kayit:
    zaman: datetime
    metin: str
    senaryo: str | None
    sira: int


class Simulasyon:
    def __init__(self, seed: int = 42, tarih: date = date(2026, 12, 16),
                 tz: ZoneInfo | None = None):
        self.r = random.Random(seed)
        self.seed = seed
        self.tarih = tarih
        self.tz = tz or ZoneInfo("Europe/Istanbul")
        self.kayitlar: dict[str, list[_Kayit]] = {AUTH: [], ACCESS: [], WINDOWS: []}
        self.senaryolar: dict[str, Senaryo] = {}
        self._sira = 0

    # ------------------------------------------------------------ temel yazıcılar

    def t(self, sa: int, dk: int = 0, sn: float = 0) -> datetime:
        return datetime(self.tarih.year, self.tarih.month, self.tarih.day) + timedelta(
            hours=sa, minutes=dk, seconds=sn)

    def _ekle(self, dosya: str, zaman: datetime, metin: str, sid: str | None) -> None:
        self._sira += 1
        self.kayitlar[dosya].append(_Kayit(zaman.replace(microsecond=0), metin, sid, self._sira))

    def ssh(self, zaman: datetime, mesaj: str, sid: str | None = None, proc: str = "sshd",
            host: str = "web01") -> None:
        pid = self.r.randint(1000, 65000)
        z = zaman.replace(microsecond=0)
        metin = f"{AYLAR[z.month - 1]} {z.day:>2} {z:%H:%M:%S} {host} {proc}[{pid}]: {mesaj}"
        self._ekle(AUTH, z, metin, sid)

    def web(self, zaman: datetime, ip: str, yol: str, status: int = 200, ua: str | None = None,
            method: str = "GET", sid: str | None = None, referer: str = "-") -> None:
        z = zaman.replace(microsecond=0)
        ofset = z.replace(tzinfo=self.tz).strftime("%z")
        boyut = self.r.randint(300, 48000) if status == 200 else self.r.randint(150, 600)
        ua = ua or self.r.choice(TARAYICILAR)
        metin = (f'{ip} - - [{z.day:02d}/{AYLAR[z.month - 1]}/{z.year}:{z:%H:%M:%S} {ofset}] '
                 f'"{method} {yol} HTTP/1.1" {status} {boyut} "{referer}" "{ua}"')
        self._ekle(ACCESS, z, metin, sid)

    def win(self, zaman: datetime, olay_no: int, hedef: str = "", yapan: str = "", ip: str = "",
            grup: str = "", sid: str | None = None, host: str = "DC01") -> None:
        tampon = io.StringIO()
        csv.writer(tampon, lineterminator="").writerow(
            [f"{zaman:%Y-%m-%d %H:%M:%S}", olay_no, host, hedef, yapan, ip, grup])
        self._ekle(WINDOWS, zaman, tampon.getvalue(), sid)

    def ham(self, dosya: str, zaman: datetime, metin: str) -> None:
        """Bozuk satır eklemek için (okuyucunun çökmediğini göstermek amacıyla)."""
        self._ekle(dosya, zaman, metin, None)

    def senaryo(self, sid: str, tur: str, ad: str, beklenen: list[str], aciklama: str = "") -> str:
        self.senaryolar[sid] = Senaryo(sid, tur, ad, beklenen, aciklama)
        return sid

    def port(self) -> int:
        return self.r.randint(32768, 60999)

    # ------------------------------------------------------------ normal trafik

    def normal_ssh(self) -> None:
        for i, kisi in enumerate(CALISANLAR):
            ip = f"10.0.0.{20 + i}"
            for _ in range(self.r.randint(1, 3)):
                z = self.t(8, 30) + timedelta(seconds=self.r.randint(0, 10 * 3600))
                if self.r.random() < 0.2:  # şifreyi yanlış yazıp tekrar deneme
                    self.ssh(z, f"Failed password for {kisi} from {ip} port {self.port()} ssh2")
                    z += timedelta(seconds=self.r.randint(4, 15))
                self._oturum(z, kisi, ip, "password")
        for saat in range(9, 19):  # dağıtım hesabı, mesai içinde saat başı
            z = self.t(saat, 0, self.r.randint(1, 50))
            self._oturum(z, "deploy", "10.0.0.5", "publickey")
        for saat in range(0, 24):  # sshd dışı satırlar (ilgisiz sayılmalı)
            self.ssh(self.t(saat, 17), "pam_unix(cron:session): session opened for user "
                     "root(uid=0) by root(uid=0)", proc="CRON")

    def _oturum(self, z: datetime, kisi: str, ip: str, yontem: str, sid: str | None = None) -> None:
        port = self.port()
        ek = ": ED25519 SHA256:Zk3p1Q9cXv2bN7" if yontem == "publickey" else ""
        self.ssh(z, f"Accepted {yontem} for {kisi} from {ip} port {port} ssh2{ek}", sid)
        self.ssh(z + timedelta(seconds=1),
                 f"pam_unix(sshd:session): session opened for user {kisi}(uid=1001) by (uid=0)",
                 sid)
        bitis = z + timedelta(seconds=self.r.randint(60, 3600))
        self.ssh(bitis, f"Received disconnect from {ip} port {port}:11: disconnected by user", sid)
        self.ssh(bitis, f"pam_unix(sshd:session): session closed for user {kisi}", sid)

    def normal_web(self) -> None:
        for _ in range(150):
            ip = f"100.64.{self.r.randint(0, 255)}.{self.r.randint(1, 254)}"
            ua = self.r.choice(TARAYICILAR)
            for _ in range(self.r.randint(1, 2)):
                z = self.t(8) + timedelta(seconds=self.r.randint(0, 15 * 3600 + 1800))
                for _ in range(self.r.randint(3, 10)):
                    yol, status, method = self._normal_istek()
                    self.web(z, ip, yol, status, ua, method)
                    if status == 200 and yol.startswith(("/urun?", "/kategori", "/")) \
                            and not yol.startswith("/static"):
                        if self.r.random() < 0.5:
                            self.web(z + timedelta(seconds=1), ip, "/static/css/site.css",
                                     self.r.choice([200, 304]), ua)
                    z += timedelta(seconds=self.r.randint(2, 40))

    def _normal_istek(self) -> tuple[str, int, str]:
        x = self.r.random()
        if x < 0.02:
            return self.r.choice(KIRIK_LINKLER), 404, "GET"
        if x < 0.30:
            return f"/urun?id={self.r.randint(1, 400)}", 200, "GET"
        if x < 0.45:
            return f"/kategori/{self.r.choice(KATEGORILER)}", 200, "GET"
        if x < 0.55:
            return f"/arama?q={quote_plus(self.r.choice(ARAMALAR))}", 200, "GET"
        if x < 0.62:
            return "/sepet", 200, "GET"
        if x < 0.66:
            return "/giris", 302, "POST"
        if x < 0.80:
            return f"/img/urun-{self.r.randint(1, 400)}.jpg", 200, "GET"
        if x < 0.90:
            return "/", 200, "GET"
        return self.r.choice(["/iletisim", "/hakkimizda", "/static/js/app.js"]), 200, "GET"

    def normal_windows(self) -> None:
        for i, kisi in enumerate(CALISANLAR + ["it_ahmet"]):
            ip = f"10.0.1.{20 + i}"
            for bas in (self.t(8, 30), self.t(13, 0)):
                z = bas + timedelta(seconds=self.r.randint(0, 3600))
                if self.r.random() < 0.15:
                    self.win(z, 4625, kisi, ip=ip)
                    z += timedelta(seconds=self.r.randint(5, 20))
                self.win(z, 4624, kisi, ip=ip)
                self.win(z + timedelta(seconds=1), 4672, kisi, ip=ip)  # ilgisiz olay
                self.win(z + timedelta(hours=self.r.randint(2, 4)), 4634, kisi, ip=ip)

    def bozuk_satirlar(self) -> None:
        self.ham(AUTH, self.t(10, 40), "Dec 16 10:4")
        self.ham(AUTH, self.t(14, 2), "#### log rotate hatası ####")
        self.ham(AUTH, self.t(18, 30), "Dex 16 18:30:00 web01 sshd[777]: Accepted password for x")
        self.ham(ACCESS, self.t(9, 12), '100.64.3.3 - - [16/Dec/2026:09:12 +0300] "GET / HTTP/1.1')
        self.ham(ACCESS, self.t(22, 5), "-- yarım kalmış satır --")
        self.ham(WINDOWS, self.t(15, 0), "2026-12-16 25:61:00,4624,DC01,ayse,,10.0.1.20,")

    # ------------------------------------------------------------ saldırılar

    def saldirilar(self) -> None:
        r = self.r

        sid = self.senaryo("S01", "saldiri", "Hızlı SSH brute-force", ["ssh_brute_force"],
                           "Saniyeler içinde root hesabına onlarca deneme")
        ip, z = "203.0.113.5", self.t(10, 15)
        for _ in range(40):
            self.ssh(z, f"Failed password for root from {ip} port {self.port()} ssh2", sid)
            z += timedelta(seconds=r.randint(1, 3))
        self.ssh(z, f"Disconnecting authenticating user root {ip} port {self.port()}: "
                 "Too many authentication failures [preauth]", sid)

        sid = self.senaryo("S02", "saldiri", "Yavaş brute-force", ["ssh_brute_force"],
                           "30 saniyede bir deneme; eşik kuralını bilerek atlatır")
        ip, z = "198.51.100.23", self.t(13, 0)
        for _ in range(30):
            p = self.port()
            self.ssh(z, f"Invalid user admin from {ip} port {p}", sid)
            self.ssh(z + timedelta(seconds=2),
                     f"Failed password for invalid user admin from {ip} port {p} ssh2", sid)
            z += timedelta(seconds=r.randint(28, 33))

        sid = self.senaryo("S03", "saldiri", "SSH password spraying",
                           ["ssh_password_spraying", "ssh_brute_force"],
                           "Tek IP, çok sayıda farklı kullanıcı adı")
        ip, z = "203.0.113.44", self.t(11, 40)
        for kul in ["admin", "test", "oracle", "postgres", "ubuntu", "guest", "user", "ftp",
                    "mysql", "git", "jenkins", "support", "backup", "info"]:
            p = self.port()
            self.ssh(z, f"Invalid user {kul} from {ip} port {p}", sid)
            self.ssh(z + timedelta(seconds=1),
                     f"Failed password for invalid user {kul} from {ip} port {p} ssh2", sid)
            z += timedelta(seconds=r.randint(4, 8))

        sid = self.senaryo("S04", "saldiri", "Brute-force sonrası başarılı giriş",
                           ["ssh_brute_force", "brute_sonrasi_basarili_giris"],
                           "mehmet hesabı tahmin edilip ele geçiriliyor")
        ip, z = "198.51.100.61", self.t(15, 20)
        for _ in range(9):
            self.ssh(z, f"Failed password for mehmet from {ip} port {self.port()} ssh2", sid)
            z += timedelta(seconds=r.randint(2, 4))
        self._oturum(z + timedelta(seconds=5), "mehmet", ip, "password", sid)

        sid = self.senaryo("S05", "saldiri", "Gece dış IP'den giriş", ["mesai_disi_giris"],
                           "Saat 03:07'de dış bir adresten ayse hesabıyla başarılı giriş")
        self._oturum(self.t(3, 7, 12), "ayse", "203.0.113.77", "password", sid)

        sid = self.senaryo("S06", "saldiri", "SQL injection denemeleri", ["sql_injection"],
                           "sqlmap; URL kodlamalı, çift kodlamalı ve karışık harfli yükler")
        ip, z = "203.0.113.9", self.t(12, 30)
        ua = "sqlmap/1.8.2#stable (https://sqlmap.org)"
        for yol, st in [
            ("/urun?id=1%27%20OR%201%3D1", 500),
            ("/urun?id=1%20UnIoN%20SeLeCt%20NULL,version()--", 200),
            ("/urun?id=1%2527%2520OR%25201%253D1", 500),
            ("/urun?id=1+AND+SLEEP(5)", 200),
            ("/urun?id=-1%20UNION/**/SELECT%20table_name%20FROM%20information_schema.tables", 200),
            ("/giris?kullanici=admin%27--&sifre=x", 302),
            ("/urun?id=1%3B%20DROP%20TABLE%20users", 500),
            ("/urun?id=@@version", 200),
        ]:
            self.web(z, ip, yol, st, ua, sid=sid)
            z += timedelta(seconds=r.randint(1, 4))

        sid = self.senaryo("S07", "saldiri", "XSS denemeleri", ["xss"],
                           "Arama ve yorum alanlarına betik enjeksiyonu")
        ip, z = "198.51.100.14", self.t(16, 5)
        for yol in [
            "/arama?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
            "/arama?q=%3CImG%20sRc%3Dx%20OnErRoR%3Dalert(document.cookie)%3E",
            "/arama?q=%253Cscript%253Ealert(1)%253C/script%253E",
            "/yorum?metin=%3Csvg%2Fonload%3Dalert(1)%3E",
            "/arama?q=javascript:alert(1)",
        ]:
            self.web(z, ip, yol, 200, TARAYICILAR[2], sid=sid)
            z += timedelta(seconds=r.randint(5, 20))

        sid = self.senaryo("S08", "saldiri", "Path traversal denemeleri", ["path_traversal"],
                           "Sunucudaki sistem dosyalarını okuma denemesi")
        ip, z = "203.0.113.120", self.t(17, 10)
        for yol, st in [
            ("/indir?dosya=..%2F..%2F..%2Fetc%2Fpasswd", 400),
            ("/indir?dosya=%252e%252e%252f%252e%252e%252fetc%252fpasswd", 404),
            ("/static/..%5c..%5cwindows%5cwin.ini", 404),
            ("/indir?dosya=....//....//etc/passwd", 400),
            ("/img/%2e%2e/%2e%2e/%2e%2e/etc/shadow", 404),
            ("/indir?dosya=/etc/passwd%00.jpg", 404),
        ]:
            self.web(z, ip, yol, st, "curl/8.5.0", sid=sid)
            z += timedelta(seconds=r.randint(2, 6))

        sid = self.senaryo("S09", "saldiri", "Dizin tarama", ["dizin_tarama"],
                           "gobuster ile 40 saniyede 80 istek")
        ip, z = "198.51.100.88", self.t(20, 15)
        var_olanlar = {"admin": 403, "login": 200, "images": 301, "css": 301, "js": 301,
                       "api": 401, "uploads": 403, "static": 301}
        for kelime in TARAMA_KELIMELERI[:80]:
            self.web(z, ip, f"/{kelime}", var_olanlar.get(kelime, 404), "gobuster/3.6", sid=sid)
            z += timedelta(milliseconds=500)

        sid = self.senaryo("S10", "saldiri", "Hassas dosya denemeleri", ["hassas_dosya"],
                           "Yapılandırma, yedek ve sürüm kontrol dosyaları aranıyor")
        ip, z = "203.0.113.200", self.t(21, 30)
        for yol, st in [("/.env", 404), ("/.git/config", 404), ("/.git/HEAD", 404),
                        ("/phpmyadmin/", 404), ("/backup.zip", 404), ("/wp-config.php.bak", 404),
                        ("/.htpasswd", 403)]:
            self.web(z, ip, yol, st, "python-requests/2.32.3", sid=sid)
            z += timedelta(seconds=r.randint(1, 3))

        sid = self.senaryo(
            "S11", "saldiri", "Windows saldırı zinciri",
            ["windows_brute_force", "brute_sonrasi_basarili_giris", "mesai_disi_giris",
             "windows_yeni_hesap", "windows_yonetici_grubu"],
            "Gece Administrator'a brute-force, başarılı giriş, yeni hesap ve yönetici "
            "grubuna ekleme")
        ip, z = "198.51.100.7", self.t(2, 40)
        for _ in range(25):
            self.win(z, 4625, "Administrator", ip=ip, sid=sid)
            z += timedelta(seconds=r.randint(2, 3))
        self.win(self.t(2, 42, 10), 4624, "Administrator", ip=ip, sid=sid)
        self.win(self.t(2, 47, 30), 4720, "destek_svc", yapan="Administrator", sid=sid)
        self.win(self.t(2, 48, 5), 4732, "destek_svc", yapan="Administrator",
                 grup="Administrators", sid=sid)

    def yaniltici(self) -> None:
        sid = self.senaryo("Y01", "yaniltici", "Gece nöbetindeki admin girişi", [],
                           "Meşru, iç ağdan gece girişi; mesai dışı kuralını tetikleyebilir")
        self._oturum(self.t(2, 10, 44), "nobetci_admin", "10.0.0.15", "publickey", sid)

        sid = self.senaryo("Y02", "yaniltici", "Arama motoru botu", [],
                           "Siteyi hızla tarayan bot; eski bağlantılar 404 döner")
        ip, z = "192.0.2.50", self.t(4, 10)
        ua = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
        istekler = [(f"/urun?id={i}", 200) for i in range(1, 46)]
        istekler += [(f"/eski-urun/{i}", 404) for i in range(1, 26)]
        self.r.shuffle(istekler)
        for yol, st in istekler:
            self.web(z, ip, yol, st, ua, sid=sid)
            z += timedelta(milliseconds=self.r.randint(500, 900))

        sid = self.senaryo("Y03", "yaniltici", "IT'nin stajyere hesap açması", [],
                           "Mesai içinde, yönetici olmayan bir gruba ekleme")
        self.win(self.t(11, 20, 15), 4720, "stajyer_zeynep", yapan="it_ahmet", sid=sid)
        self.win(self.t(11, 21, 2), 4732, "stajyer_zeynep", yapan="it_ahmet",
                 grup="Remote Desktop Users", sid=sid)

    # ------------------------------------------------------------ çıktı

    def uret(self) -> Simulasyon:
        self.normal_ssh()
        self.normal_web()
        self.normal_windows()
        self.bozuk_satirlar()
        self.saldirilar()
        self.yaniltici()
        return self

    def yaz(self, klasor: Path) -> dict:
        klasor.mkdir(parents=True, exist_ok=True)
        for s in self.senaryolar.values():
            s.satirlar = {}
        hashler = {}
        for dosya, kayitlar in self.kayitlar.items():
            kayitlar.sort(key=lambda k: (k.zaman, k.sira))
            satirlar = []
            ilk_no = 1
            if dosya == WINDOWS:
                satirlar.append(",".join(WIN_BASLIK))
                ilk_no = 2
            for no, k in enumerate(kayitlar, start=ilk_no):
                satirlar.append(k.metin)
                if k.senaryo:
                    self.senaryolar[k.senaryo].satirlar.setdefault(dosya, []).append(no)
            icerik = ("\n".join(satirlar) + "\n").encode("utf-8")
            (klasor / dosya).write_bytes(icerik)
            hashler[dosya] = hashlib.sha256(icerik).hexdigest()

        etiketler = {
            "meta": {
                "seed": self.seed,
                "tarih": self.tarih.isoformat(),
                "saat_dilimi": str(self.tz.key),
                "referans_tarih": (self.tarih + timedelta(days=1)).isoformat(),
                "dosyalar": list(self.kayitlar),
                "sha256": hashler,
                "aciklama": "Cevap anahtarı: her senaryonun hangi satırlardan oluştuğu ve "
                            "hangi kuralların onu yakalaması beklendiği.",
            },
            "senaryolar": [s.__dict__ for s in self.senaryolar.values()],
        }
        (klasor / "etiketler.json").write_text(
            json.dumps(etiketler, ensure_ascii=False, indent=2), encoding="utf-8", newline="\n")
        return etiketler


def simule_et(klasor: Path, seed: int = 42, tarih: date = date(2026, 12, 16),
              tz: ZoneInfo | None = None) -> dict:
    return Simulasyon(seed, tarih, tz).uret().yaz(klasor)
