from datetime import datetime

import pytest

from nobetci.parsers import OKUYUCULAR, SatirHatasi, dosya_oku
from nobetci.parsers.base import ILGISIZ

APACHE = OKUYUCULAR["apache"]
WIN = OKUYUCULAR["windows"]


def test_apache_combined(baglam):
    o = APACHE.satir_oku('203.0.113.9 - - [16/Dec/2026:10:15:32 +0300] "GET /urun?id=1%27 '
                         'HTTP/1.1" 500 512 "-" "sqlmap/1.8"', 3, baglam)
    assert (o.src_ip, o.method, o.path, o.status, o.user_agent) == (
        "203.0.113.9", "GET", "/urun?id=1%27", 500, "sqlmap/1.8")
    assert o.timestamp == datetime(2026, 12, 16, 7, 15, 32)


def test_apache_saat_dilimi_satirdan_alinir(baglam):
    o = APACHE.satir_oku('1.2.3.4 - - [16/Dec/2026:10:00:00 -0500] "GET / HTTP/1.1" 200 1',
                         1, baglam)
    assert o.timestamp == datetime(2026, 12, 16, 15, 0, 0)


def test_apache_bos_istek(baglam):
    o = APACHE.satir_oku('1.2.3.4 - - [16/Dec/2026:10:00:00 +0300] "-" 408 0 "-" "-"', 1, baglam)
    assert (o.method, o.path, o.user_agent, o.status) == (None, None, None, 408)


@pytest.mark.parametrize("satir", [
    '1.2.3.4 - - [16/Dec/2026:10:00 +0300] "GET / HTTP/1.1',
    "-- yarım satır --",
    '1.2.3.4 - - [16/Xyz/2026:10:00:00 +0300] "GET / HTTP/1.1" 200 1',
])
def test_apache_bozuk(baglam, satir):
    with pytest.raises(SatirHatasi):
        APACHE.satir_oku(satir, 1, baglam)


def test_windows_basarisiz_oturum(baglam):
    o = WIN.satir_oku("2026-12-16 10:15:32,4625,DC01,Administrator,,198.51.100.7,", 2, baglam)
    assert (o.event_type, o.event_id, o.user, o.src_ip, o.host) == (
        "win_logon_failed", 4625, "Administrator", "198.51.100.7", "DC01")
    assert o.timestamp == datetime(2026, 12, 16, 7, 15, 32)


def test_windows_grup_ekleme(baglam):
    o = WIN.satir_oku("2026-12-16 02:48:05,4732,DC01,destek_svc,Administrator,,Administrators",
                      2, baglam)
    assert (o.event_type, o.user, o.actor, o.group_name, o.src_ip) == (
        "win_group_member_added", "destek_svc", "Administrator", "Administrators", None)


def test_windows_bilinmeyen_olay_ilgisiz(baglam):
    assert WIN.satir_oku("2026-12-16 10:00:00,4634,DC01,ayse,,,", 2, baglam) is ILGISIZ


def test_windows_bozuk_zaman(baglam):
    with pytest.raises(SatirHatasi):
        WIN.satir_oku("2026-12-16 25:61:00,4624,DC01,ayse,,10.0.1.20,", 2, baglam)


def test_dosya_tanima_ve_bozuk_satir_sayimi(tmp_path, tz):
    ssh = tmp_path / "auth.log"
    ssh.write_text("Dec 16 10:15:32 web01 sshd[1]: Failed password for root from 203.0.113.5 "
                   "port 1 ssh2\nbozuk satır\n\nDec 16 10:15:33 web01 sshd[1]: Connection "
                   "closed by 203.0.113.5\n", encoding="utf-8")
    win = tmp_path / "olaylar.csv"
    win.write_text("TimeCreated,EventID,Computer,TargetUserName,SubjectUserName,IpAddress,"
                   "GroupName\n2026-12-16 10:00:00,4624,DC01,ayse,,10.0.1.2,\n", encoding="utf-8")
    okuyucu, sonuc = dosya_oku(ssh, tz)
    assert okuyucu.ad == "ssh"
    assert (len(sonuc.olaylar), sonuc.ilgisiz, sonuc.hatali) == (1, 1, 1)
    assert sonuc.hatali_ornekler == [(2, "bozuk satır")]
    okuyucu, sonuc = dosya_oku(win, tz)
    assert okuyucu.ad == "windows" and sonuc.olaylar[0].line_no == 2
