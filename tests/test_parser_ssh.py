from datetime import datetime

import pytest

from nobetci.parsers import OKUYUCULAR, OkumaBaglami, SatirHatasi
from nobetci.parsers.base import ILGISIZ

SSH = OKUYUCULAR["ssh"]


def test_basarisiz_giris(baglam):
    o = SSH.satir_oku("Dec 16 10:15:32 web01 sshd[1234]: Failed password for root from "
                      "203.0.113.5 port 52344 ssh2", 7, baglam)
    assert (o.event_type, o.user, o.src_ip, o.host, o.line_no) == (
        "ssh_failed", "root", "203.0.113.5", "web01", 7)
    # İstanbul 10:15 -> UTC 07:15
    assert o.timestamp == datetime(2026, 12, 16, 7, 15, 32)


def test_gecersiz_kullanici_ile_basarisiz_giris(baglam):
    o = SSH.satir_oku("Dec 16 10:15:32 web01 sshd[1]: Failed password for invalid user oracle "
                      "from 198.51.100.4 port 4 ssh2", 1, baglam)
    assert (o.event_type, o.user) == ("ssh_failed", "oracle")


def test_basarili_publickey(baglam):
    o = SSH.satir_oku("Dec  6 09:00:01 web01 sshd[9]: Accepted publickey for deploy from "
                      "10.0.0.5 port 50000 ssh2: ED25519 SHA256:abc", 1, baglam)
    assert (o.event_type, o.user, o.src_ip) == ("ssh_success", "deploy", "10.0.0.5")


def test_ilgisiz_satirlar(baglam):
    assert SSH.satir_oku("Dec 16 10:15:33 web01 sshd[1]: pam_unix(sshd:session): session "
                         "opened for user ayse(uid=1001) by (uid=0)", 1, baglam) is ILGISIZ
    assert SSH.satir_oku("Dec 16 10:17:01 web01 CRON[5]: pam_unix(cron:session): session "
                         "opened for user root", 1, baglam) is ILGISIZ


@pytest.mark.parametrize("satir", ["Dec 16 10:4", "#### bozuk ####",
                                   "Dex 16 10:00:00 web01 sshd[1]: Accepted password for x"])
def test_bozuk_satir_hata_verir(baglam, satir):
    with pytest.raises(SatirHatasi):
        SSH.satir_oku(satir, 1, baglam)


def test_iso_zaman_damgasi(baglam):
    o = SSH.satir_oku("2026-12-16T10:15:32.123+03:00 web01 sshd[1]: Failed password for root "
                      "from 203.0.113.5 port 1 ssh2", 1, baglam)
    assert o.timestamp == datetime(2026, 12, 16, 7, 15, 32, 123000)


def test_yilbasi_gecisi(tz):
    """Ocak ayında okunan dosyadaki Aralık satırları bir önceki yıla aittir."""
    b = OkumaBaglami(referans=datetime(2027, 1, 2, 9, 0, tzinfo=tz), saat_dilimi=tz)
    aralik = SSH.satir_oku("Dec 31 23:59:00 h sshd[1]: Failed password for root from "
                           "203.0.113.5 port 1 ssh2", 1, b)
    ocak = SSH.satir_oku("Jan  1 00:01:00 h sshd[1]: Failed password for root from "
                         "203.0.113.5 port 1 ssh2", 2, b)
    assert aralik.timestamp == datetime(2026, 12, 31, 20, 59)
    assert ocak.timestamp == datetime(2026, 12, 31, 21, 1)
    assert aralik.timestamp < ocak.timestamp
