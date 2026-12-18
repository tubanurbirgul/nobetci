from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from nobetci.config import PROJE_KOKU
from nobetci.engine import KuralHatasi, coz, kural_calistir, kural_oku, kurallari_yukle

KURALLAR = {k.id: k for k in kurallari_yukle(PROJE_KOKU / "rules")}
T0 = datetime(2026, 12, 16, 7, 0, 0)  # UTC (İstanbul 10:00)


def olay(sn=0, **alanlar):
    varsayilan = dict(log_type="ssh", event_type="ssh_failed", src_ip="203.0.113.5", user="root",
                      actor=None, host=None, method=None, path=None, status=None,
                      user_agent=None, event_id=None, group_name=None)
    varsayilan.update(alanlar)
    return SimpleNamespace(timestamp=T0 + timedelta(seconds=sn), **varsayilan)


def calistir(kural_id, olaylar, tz):
    return kural_calistir(KURALLAR[kural_id], sorted(olaylar, key=lambda o: o.timestamp), tz)


def test_12_kural_yuklenir():
    assert len(KURALLAR) == 12
    assert {k.tip for k in KURALLAR.values()} == {"esik", "desen", "eslesme", "saat", "sirali"}


def test_esik_4_denemede_tetiklenmez_5te_tetiklenir(tz):
    assert calistir("ssh_brute_force", [olay(i * 5) for i in range(4)], tz) == []
    vakalar = calistir("ssh_brute_force", [olay(i * 5) for i in range(5)], tz)
    assert len(vakalar) == 1 and len(vakalar[0].olaylar) == 5


def test_pencere_disindaki_denemeler_sayilmaz(tz):
    # 30 saniyede bir: 60 sn'lik pencereye en fazla 3 deneme sığar (yavaş brute-force)
    assert calistir("ssh_brute_force", [olay(i * 30) for i in range(20)], tz) == []


def test_60_deneme_tek_alarm(tz):
    vakalar = calistir("ssh_brute_force", [olay(i * 2) for i in range(60)], tz)
    assert len(vakalar) == 1 and len(vakalar[0].olaylar) == 60


def test_farkli_iplerin_denemeleri_ayri_gruplanir(tz):
    olaylar = [olay(i, src_ip="203.0.113.1") for i in range(3)]
    olaylar += [olay(i, src_ip="203.0.113.2") for i in range(3)]
    assert calistir("ssh_brute_force", olaylar, tz) == []


def test_password_spraying_farkli_kullanici_sayar(tz):
    ayni = [olay(i * 5, user="root") for i in range(10)]
    assert calistir("ssh_password_spraying", ayni, tz) == []
    farkli = [olay(i * 5, user=f"kullanici{i}") for i in range(6)]
    vakalar = calistir("ssh_password_spraying", farkli, tz)
    assert len(vakalar) == 1 and vakalar[0].ek["farkli"] == 6


def test_brute_force_sonrasi_basarili_giris(tz):
    olaylar = [olay(i * 3) for i in range(6)] + [olay(30, event_type="ssh_success")]
    vakalar = calistir("brute_sonrasi_basarili_giris", olaylar, tz)
    assert len(vakalar) == 1 and vakalar[0].ek["once_sayi"] == 6
    # Tek bir yanlış şifre sonrası giriş normaldir
    normal = [olay(0), olay(10, event_type="ssh_success")]
    assert calistir("brute_sonrasi_basarili_giris", normal, tz) == []


@pytest.mark.parametrize("yol", [
    "/urun?id=1%27%20OR%201%3D1",
    "/urun?id=1%2527%2520OR%25201%253D1",          # çift kodlama
    "/urun?id=1%20UnIoN%20SeLeCt%20NULL--",        # karışık harf
    "/urun?id=-1%20UNION/**/SELECT%20a",           # yorumla boşluk atlatma
    "/urun?id=1+AND+SLEEP(5)",
])
def test_sql_injection_yakalanir(tz, yol):
    assert calistir("sql_injection", [olay(log_type="web", event_type="http_request",
                                           path=yol)], tz)


@pytest.mark.parametrize("yol", ["/urun?id=42", "/arama?q=telefon+k%C4%B1l%C4%B1f%C4%B1",
                                 "/kategori/ev-ve-yasam", "/static/css/site.css", "/"])
def test_normal_istekler_alarm_uretmez(tz, yol):
    o = olay(log_type="web", event_type="http_request", path=yol, status=200)
    for kural_id in ("sql_injection", "xss", "path_traversal", "hassas_dosya"):
        assert calistir(kural_id, [o], tz) == [], kural_id


def test_xss_ve_path_traversal_kodlanmis(tz):
    xss = olay(log_type="web", event_type="http_request",
               path="/arama?q=%253Cscript%253Ealert(1)%253C/script%253E")
    pt = olay(log_type="web", event_type="http_request",
              path="/indir?dosya=%252e%252e%252f%252e%252e%252fetc%252fpasswd")
    assert calistir("xss", [xss], tz)
    assert calistir("path_traversal", [pt], tz)


def test_coz_cift_kodlama():
    assert coz("%2527%2520OR") == "' or"


def test_mesai_disi_yerel_saate_gore(tz):
    gece = olay(0, event_type="ssh_success")  # T0 = İstanbul 10:00 -> mesai içi
    assert calistir("mesai_disi_giris", [gece], tz) == []
    gece.timestamp = datetime(2026, 12, 16, 0, 7)  # UTC 00:07 = İstanbul 03:07
    assert len(calistir("mesai_disi_giris", [gece], tz)) == 1
    gece.timestamp = datetime(2026, 12, 15, 22, 30)  # UTC 22:30 = İstanbul 01:30
    assert len(calistir("mesai_disi_giris", [gece], tz)) == 1


def test_yonetici_grubu_sadece_yonetici_gruplari(tz):
    yonetici = olay(log_type="windows", event_type="win_group_member_added", src_ip=None,
                    user="destek_svc", group_name="administrators")
    rdp = olay(log_type="windows", event_type="win_group_member_added", src_ip=None,
               user="stajyer", group_name="Remote Desktop Users")
    assert len(calistir("windows_yonetici_grubu", [yonetici, rdp], tz)) == 1


def test_gecersiz_kural_anlasilir_hata(tmp_path: Path):
    yol = tmp_path / "bozuk.yaml"
    yol.write_text("id: x\nad: X\ntip: esik\nonem: cok_yuksek\nmitre: T1\nozet: x\n",
                   encoding="utf-8")
    with pytest.raises(KuralHatasi, match="geçersiz önem"):
        kural_oku(yol)
    yol.write_text("id: x\nad: X\ntip: esik\nonem: orta\nmitre: T1\nozet: x\nesik: 5\n",
                   encoding="utf-8")
    with pytest.raises(KuralHatasi, match="pencere_sn"):
        kural_oku(yol)
