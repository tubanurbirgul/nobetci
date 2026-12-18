import ipaddress
import json
from datetime import datetime

import pytest

from nobetci.config import PROJE_KOKU
from nobetci.engine import kurallari_yukle
from nobetci.evaluate import etiketleri_oku, simulasyon_olc, toplam
from nobetci.models import Alert, Event, oturum_ac
from nobetci.services import log_yukle, tespit_et
from nobetci.simulator import simule_et

BELGE_BLOKLARI = [ipaddress.ip_network(n) for n in
                  ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


@pytest.fixture(scope="module")
def sim(tmp_path_factory):
    klasor = tmp_path_factory.mktemp("sim")
    simule_et(klasor, seed=42)
    return klasor


@pytest.fixture(scope="module")
def db(sim, tmp_path_factory):
    from zoneinfo import ZoneInfo
    tz = ZoneInfo("Europe/Istanbul")
    yol = str(tmp_path_factory.mktemp("db") / "test.db")
    etiket = etiketleri_oku(sim / "etiketler.json")
    ref = datetime.fromisoformat(etiket["meta"]["referans_tarih"])
    with oturum_ac(yol) as o:
        for d in etiket["meta"]["dosyalar"]:
            log_yukle(o, sim / d, tz, referans=ref)
        tespit_et(o, kurallari_yukle(PROJE_KOKU / "rules"), tz)
    return yol


def test_ayni_seed_ayni_cikti(sim, tmp_path):
    simule_et(tmp_path, seed=42)
    for d in ("auth.log", "access.log", "windows_security.csv", "etiketler.json"):
        assert (sim / d).read_bytes() == (tmp_path / d).read_bytes(), d


def test_farkli_seed_farkli_cikti(sim, tmp_path):
    simule_et(tmp_path, seed=7)
    assert (sim / "access.log").read_bytes() != (tmp_path / "access.log").read_bytes()


def test_etiketler_dogru_satirlari_gosterir(sim):
    etiket = json.loads((sim / "etiketler.json").read_text(encoding="utf-8"))
    s01 = next(s for s in etiket["senaryolar"] if s["id"] == "S01")
    satirlar = (sim / "auth.log").read_text(encoding="utf-8").splitlines()
    for no in s01["satirlar"]["auth.log"]:
        assert "203.0.113.5" in satirlar[no - 1]


def test_saldirgan_ipleri_belgelendirme_bloklarinda(sim):
    etiket = json.loads((sim / "etiketler.json").read_text(encoding="utf-8"))
    for dosya, ayirici in (("auth.log", " from "), ("access.log", None)):
        satirlar = (sim / dosya).read_text(encoding="utf-8").splitlines()
        for s in etiket["senaryolar"]:
            if s["tur"] != "saldiri":
                continue
            for no in s["satirlar"].get(dosya, []):
                satir = satirlar[no - 1]
                if ayirici and ayirici not in satir:
                    continue
                ip = satir.split(ayirici)[1].split()[0] if ayirici else satir.split()[0]
                assert any(ipaddress.ip_address(ip) in b for b in BELGE_BLOKLARI), satir


def test_tekrar_tespit_alarm_cogaltmaz_ve_durumu_korur(db):
    from zoneinfo import ZoneInfo
    tz = ZoneInfo("Europe/Istanbul")
    with oturum_ac(db) as o:
        alarm = o.query(Alert).first()
        alarm.status = "inceleniyor"
        o.commit()
        once = o.query(Alert).count()
        sonuc = tespit_et(o, kurallari_yukle(PROJE_KOKU / "rules"), tz)
        assert sonuc.yeni == 0 and sonuc.guncellenen == 0 and sonuc.degismeyen == once
        assert o.query(Alert).count() == once
        assert o.get(Alert, alarm.id).status == "inceleniyor"


def test_ayni_dosya_iki_kez_yuklenmez(db, sim):
    from zoneinfo import ZoneInfo
    with oturum_ac(db) as o:
        once = o.query(Event).count()
        s = log_yukle(o, sim / "auth.log", ZoneInfo("Europe/Istanbul"))
        assert s.zaten_yuklu and o.query(Event).count() == once


def test_olcum_sonuclari_tasarlandigi_gibi(db, sim):
    """CI'da doğruluğun düşmediğini kontrol eder. Bilinen zayıflıklar da burada sabitlenir."""
    with oturum_ac(db) as o:
        olcum = {x.kural_id: x for x in simulasyon_olc(
            o, etiketleri_oku(sim / "etiketler.json"), kurallari_yukle(PROJE_KOKU / "rules"))}
    assert olcum["ssh_brute_force"].recall == 0.75          # yavaş brute-force kaçırılıyor
    assert olcum["ssh_brute_force"].kacirilanlar == ["S02 Yavaş brute-force"]
    assert olcum["mesai_disi_giris"].yanlis == 1             # gece nöbetçisi admin
    assert olcum["dizin_tarama"].yanlis == 1                 # arama motoru botu
    assert olcum["windows_yeni_hesap"].yanlis == 1           # IT stajyer hesabı
    for kural_id in ("sql_injection", "xss", "path_traversal", "hassas_dosya",
                     "brute_sonrasi_basarili_giris", "windows_yonetici_grubu"):
        assert olcum[kural_id].precision == 1.0 and olcum[kural_id].recall == 1.0, kural_id
    t = toplam(list(olcum.values()))
    assert t.precision >= 0.80 and t.recall >= 0.90
