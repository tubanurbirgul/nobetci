"""Paket 2: web paneli – kimlik doğrulama, yetki, güvenlik başlıkları, yükleme ve canlı mod.

Testlerdeki şifreler sadece bu geçici test veritabanları içindir.
"""

from __future__ import annotations

import io
import re
from datetime import date

from conftest import KOK, KURALLAR, SIFRELER
from sqlalchemy import select

from nobetci.models import AuditLog, oturum_ac
from nobetci.services import kurallari_getir
from nobetci.web.soket import socketio

STATIK = KOK / "nobetci" / "web" / "static"


def giris(client, ad: str, sifre: str | None = None):
    return client.post("/api/auth/giris", json={"kullanici": ad, "sifre": sifre or SIFRELER[ad]})


def token(client, ad: str) -> dict:
    r = giris(client, ad)
    assert r.status_code == 200, r.get_json()
    return {"Authorization": f"Bearer {r.get_json()['access_token']}"}


# ---------------------------------------------------------------- kimlik doğrulama

def test_giris_basarili_ve_refresh_cerezi_guvenli(client):
    r = giris(client, "analist")
    assert r.status_code == 200
    veri = r.get_json()
    assert veri["kullanici"]["rol"] == "analist" and "access_token" in veri
    cerezler = r.headers.getlist("Set-Cookie")
    refresh = next(c for c in cerezler if c.startswith("refresh_token_cookie="))
    assert "HttpOnly" in refresh and "SameSite=Strict" in refresh and "Path=/api/auth/" in refresh
    # access token çereze yazılmaz, sadece JSON'da döner (JS belleğinde tutulur)
    assert not any(c.startswith("access_token_cookie=") for c in cerezler)


def test_yanlis_sifre_genel_mesaj(client):
    r1 = giris(client, "analist", "yanlis-sifre-1")
    r2 = giris(client, "olmayan_kisi", "yanlis-sifre-1")
    assert r1.status_code == r2.status_code == 401
    # kullanıcı adının var olup olmadığı belli edilmez
    assert r1.get_json()["hata"] == r2.get_json()["hata"]


def test_giris_hiz_siniri(client, app):
    for _ in range(5):
        assert giris(client, "admin", "yanlis-sifre-1").status_code == 401
    r = giris(client, "admin")  # doğru şifre bile olsa 6. deneme engellenir
    assert r.status_code == 429 and "Retry-After" in r.headers
    with app.app_context(), oturum_ac(app.config["NOBETCI_DB"]) as o:
        islemler = [d.action for d in o.scalars(select(AuditLog))]
    assert islemler.count("giris_basarisiz") == 5 and "giris_engellendi" in islemler


def test_tokensiz_istek_401(client):
    assert client.get("/api/ozet").status_code == 401
    assert client.get("/api/ozet", headers={"Authorization": "Bearer sahte.token.degeri"}
                      ).status_code == 401


def test_refresh_csrf_gerektirir(client):
    giris(client, "izleyici")
    assert client.post("/api/auth/yenile").status_code == 401  # CSRF başlığı yok
    csrf = client.get_cookie("csrf_refresh_token").value
    r = client.post("/api/auth/yenile", headers={"X-CSRF-TOKEN": csrf})
    assert r.status_code == 200 and r.get_json()["kullanici"]["kullanici"] == "izleyici"


def test_cikis_refresh_tokeni_iptal_eder(client):
    giris(client, "izleyici")
    csrf = client.get_cookie("csrf_refresh_token").value
    eski_refresh = client.get_cookie("refresh_token_cookie", path="/api/auth/").value
    assert client.post("/api/auth/cikis", headers={"X-CSRF-TOKEN": csrf}).status_code == 200
    client.set_cookie("refresh_token_cookie", eski_refresh, path="/api/auth/")
    client.set_cookie("csrf_refresh_token", csrf)
    assert client.post("/api/auth/yenile", headers={"X-CSRF-TOKEN": csrf}).status_code == 401


def test_devre_disi_kullanicinin_tokeni_reddedilir(client):
    analist = token(client, "analist")
    admin = token(client, "admin")
    kid = next(k["id"] for k in client.get("/api/kullanicilar", headers=admin).get_json()
               if k["kullanici"] == "analist")
    assert client.patch(f"/api/kullanicilar/{kid}", json={"aktif": False},
                        headers=admin).status_code == 200
    assert client.get("/api/ozet", headers=analist).status_code == 401
    assert giris(client, "analist").status_code == 401


# ---------------------------------------------------------------- roller

def test_izleyici_okur_ama_degistiremez(client):
    h = token(client, "izleyici")
    assert client.get("/api/alarmlar", headers=h).status_code == 200
    assert client.patch("/api/alarmlar/1", json={"durum": "inceleniyor"},
                        headers=h).status_code == 403
    assert client.post("/api/alarmlar/1/not", json={"metin": "x"}, headers=h).status_code == 403
    assert client.post("/api/yukle", headers=h).status_code == 403


def test_analist_alarm_kapatir_ve_denetime_yazilir(client):
    h = token(client, "analist")
    r = client.patch("/api/alarmlar/1", json={"durum": "kapatildi_yanlis", "atanan": "analist"},
                     headers=h)
    assert r.status_code == 200 and r.get_json()["durum"] == "kapatildi_yanlis"
    assert client.patch("/api/alarmlar/1", json={"durum": "uydurma"}, headers=h).status_code == 400
    # analist denetim kaydını göremez, admin görür
    assert client.get("/api/denetim", headers=h).status_code == 403
    kayitlar = client.get("/api/denetim?islem=alarm_guncelle",
                          headers=token(client, "admin")).get_json()["kayitlar"]
    assert kayitlar[0]["kullanici"] == "analist" and kayitlar[0]["hedef"] == "alarm #1"
    assert "kapatildi_yanlis" in kayitlar[0]["detay"]


def test_kural_degisikligi_sadece_admin_ve_tespiti_etkiler(client, app):
    assert client.patch("/api/kurallar/ssh_brute_force", json={"aktif": False},
                        headers=token(client, "analist")).status_code == 403
    admin = token(client, "admin")
    assert client.patch("/api/kurallar/ssh_brute_force", json={"aktif": False},
                        headers=admin).status_code == 200
    assert client.patch("/api/kurallar/sql_injection", json={"esik": 3},
                        headers=admin).status_code == 400  # desen kuralında eşik yok
    assert client.patch("/api/kurallar/ssh_brute_force", json={"esik": 0},
                        headers=admin).status_code == 400
    kural = next(k for k in client.get("/api/kurallar", headers=admin).get_json()
                 if k["id"] == "ssh_brute_force")
    assert kural["aktif"] is False and kural["degistiren"] == "admin"
    with oturum_ac(app.config["NOBETCI_DB"]) as o:
        assert "ssh_brute_force" not in {k.id for k in kurallari_getir(o, KURALLAR)}


# ---------------------------------------------------------------- uç noktalar

def test_okuma_uc_noktalari(client):
    h = token(client, "izleyici")
    ozet = client.get("/api/ozet", headers=h).get_json()
    assert ozet["alarm_sayisi"] > 0 and len(ozet["saatlik"]) == 24
    detay = client.get("/api/alarmlar/1", headers=h).get_json()
    assert detay["kanit"] and detay["kural_aciklama"]
    assert client.get("/api/ip/203.0.113.5", headers=h).get_json()["olay_sayisi"] > 0
    assert client.get("/api/ip/<script>", headers=h).status_code == 400
    assert client.get("/api/olaylar?q=sqlmap&boyut=5", headers=h).get_json()["toplam"] > 0


def test_harita_sadece_simule_konum_gosterir(client):
    veri = client.get("/api/harita", headers=token(client, "izleyici")).get_json()
    assert veri["noktalar"]
    assert all(n["konum"]["simule"] is True for n in veri["noktalar"])
    assert not any(n["ip"].startswith("10.") for n in veri["noktalar"])


def test_analist_kullanici_listesinde_hassas_alan_gormez(client):
    liste = client.get("/api/kullanicilar", headers=token(client, "analist")).get_json()
    assert {k["kullanici"] for k in liste} == {"admin", "analist"}
    assert all(set(k) == {"kullanici", "rol"} for k in liste)


def test_admin_zayif_sifreyle_kullanici_olusturamaz(client):
    h = token(client, "admin")
    assert client.post("/api/kullanicilar", json={"kullanici": "ayse", "sifre": "1234567890",
                                                  "rol": "analist"}, headers=h).status_code == 400
    assert client.post("/api/kullanicilar", json={"kullanici": "ayse", "sifre": "Guclu-Sifre-42",
                                                  "rol": "analist"}, headers=h).status_code == 201
    assert giris(client, "ayse", "Guclu-Sifre-42").status_code == 200


# ---------------------------------------------------------------- log yükleme

SSH_LOG = "".join(
    f"Dec 17 03:00:{i:02d} web01 sshd[{900 + i}]: Failed password for root from 192.0.2.250 "
    f"port {40000 + i} ssh2\n" for i in range(8)).encode()


def test_yukleme_uzanti_ve_boyut_kontrolu(client, app):
    h = token(client, "analist")
    r = client.post("/api/yukle", headers=h, content_type="multipart/form-data",
                    data={"dosya": (io.BytesIO(b"MZ\x90\x00"), "zararli.exe")})
    assert r.status_code == 400
    app.config["MAX_CONTENT_LENGTH"] = 1024
    r = client.post("/api/yukle", headers=h, content_type="multipart/form-data",
                    data={"dosya": (io.BytesIO(b"x" * 4096), "buyuk.log")})
    assert r.status_code == 413


def test_yukleme_tespit_calistirir_ve_tekrar_reddedilir(client):
    h = token(client, "analist")
    gonder = lambda: client.post(  # noqa: E731
        "/api/yukle", headers=h, content_type="multipart/form-data",
        data={"dosya": (io.BytesIO(SSH_LOG), "../../etc/sunucu.log"), "tur": "ssh"})
    r = gonder()
    assert r.status_code == 201, r.get_json()
    veri = r.get_json()
    assert veri["olay"] == 8 and veri["yeni_alarm"] >= 1
    assert "/" not in veri["dosya"] and ".." not in veri["dosya"]  # dosya adı temizlenir
    assert gonder().status_code == 409


# ---------------------------------------------------------------- XSS / CSP

def test_guvenlik_basliklari(client):
    r = client.get("/")
    assert r.status_code == 200
    csp = r.headers["Content-Security-Policy"]
    assert "script-src 'self'" in csp and "unsafe-inline" not in csp and "unsafe-eval" not in csp
    assert "frame-ancestors 'none'" in csp and "object-src 'none'" in csp
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"


def test_saldiri_yuku_ham_olarak_saklanir(client):
    """Not ve log içeriği sunucuda değiştirilmez; kaçış arayüzde textContent ile yapılır."""
    h = token(client, "analist")
    yuk = '<img src=x onerror="alert(1)"><script>alert(2)</script>'
    assert client.post("/api/alarmlar/1/not", json={"metin": yuk}, headers=h).status_code == 201
    notlar = client.get("/api/alarmlar/1", headers=h).get_json()["notlar"]
    assert notlar[-1]["metin"] == yuk
    r = client.get("/api/alarmlar/1", headers=h)
    assert r.mimetype == "application/json"


def test_arayuz_html_enjeksiyonu_yapmaz():
    js = (STATIK / "js" / "app.js").read_text(encoding="utf-8")
    kod = re.sub(r"/\*.*?\*/", "", js, flags=re.S)  # açıklama satırlarını hariç tut
    for yasak in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(",
                  "new Function", "localStorage"):
        assert yasak not in kod, yasak


def test_index_satir_ici_kod_icermez():
    html = (STATIK / "index.html").read_text(encoding="utf-8")
    assert all("src=" in s for s in re.findall(r"<script[^>]*>", html))
    assert "<style" not in html and " style=" not in html
    assert not re.search(r"\son[a-z]+=", html)


# ---------------------------------------------------------------- Socket.IO ve canlı mod

def test_soket_token_olmadan_reddedilir(app, client):
    assert not socketio.test_client(app, flask_test_client=client).is_connected()
    assert not socketio.test_client(app, flask_test_client=client,
                                    auth={"token": "sahte"}).is_connected()
    refresh = client.get_cookie  # refresh token soket için kabul edilmez
    giris(client, "izleyici")
    sahte = refresh("refresh_token_cookie", path="/api/auth/").value
    assert not socketio.test_client(app, flask_test_client=client,
                                    auth={"token": sahte}).is_connected()


def test_canli_akis_alarm_yayinlar(app, client):
    erisim = token(client, "izleyici")["Authorization"].split()[1]
    soket = socketio.test_client(app, flask_test_client=client, auth={"token": erisim})
    assert soket.is_connected()
    akis = app.extensions["nobetci_canli"]
    akis.hiz = 50_000
    akis.hazirla(seed=7, tarih=date(2026, 12, 18))
    with app.app_context():
        for _ in range(500):
            if not akis.adim():
                break
    assert akis.alarm_sayisi > 0
    olaylar = [m["name"] for m in soket.get_received()]
    assert olaylar.count("yeni_alarm") == akis.alarm_sayisi
    assert "canli_durum" in olaylar
    soket.disconnect()
