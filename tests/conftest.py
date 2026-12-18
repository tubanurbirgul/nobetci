import shutil
from datetime import date, datetime
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest

from nobetci import config
from nobetci.models import User, motoru_kapat, oturum_ac
from nobetci.parsers import OkumaBaglami
from nobetci.services import kurallari_getir, log_yukle, tespit_et
from nobetci.simulator import simule_et
from nobetci.web import create_app
from nobetci.web.guvenlik import sifre_hashle

TZ = ZoneInfo("Europe/Istanbul")


@pytest.fixture
def tz():
    return TZ


@pytest.fixture
def baglam():
    return OkumaBaglami(referans=datetime(2026, 12, 17, 12, 0, tzinfo=TZ), saat_dilimi=TZ)


# ---------------------------------------------------------------- panel testleri (Paket 2-3)

KOK = Path(__file__).resolve().parents[1]
KURALLAR = KOK / "rules"
SIFRELER = {"admin": "TestAdmin-123", "analist": "TestAnalist-123", "izleyici": "TestIzleyici-123"}


@pytest.fixture(scope="session")
def sablon_db(tmp_path_factory):
    """Simülasyon verisi + 3 kullanıcıyla bir kez hazırlanan şablon veritabanı."""
    klasor = tmp_path_factory.mktemp("sablon")
    tz = config.saat_dilimi()
    etiket = simule_et(klasor / "veri", seed=42, tarih=date(2026, 12, 16), tz=tz)
    referans = datetime.fromisoformat(etiket["meta"]["referans_tarih"]).replace(tzinfo=tz)
    db = str(klasor / "sablon.db")
    with oturum_ac(db) as oturum:
        for ad in etiket["meta"]["dosyalar"]:
            log_yukle(oturum, klasor / "veri" / ad, tz, referans=referans)
        tespit_et(oturum, kurallari_getir(oturum, KURALLAR), tz)
        for rol, sifre in SIFRELER.items():
            oturum.add(User(username=rol, password_hash=sifre_hashle(sifre), role=rol))
        oturum.commit()
    motoru_kapat(db)
    return db


@pytest.fixture
def app(sablon_db, tmp_path):
    db = str(tmp_path / "panel.db")
    shutil.copy(sablon_db, db)
    uygulama = create_app(db, KURALLAR, jwt_gizli="test-gizli-anahtar-" + "x" * 32)
    uygulama.config["TESTING"] = True
    yield uygulama
    motoru_kapat(db)


@pytest.fixture
def client(app):
    return app.test_client()


