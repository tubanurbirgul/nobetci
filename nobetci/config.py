"""Ortam değişkenleriyle değiştirilebilen ayarlar."""

from __future__ import annotations

import os
from pathlib import Path
from zoneinfo import ZoneInfo

from dotenv import load_dotenv

PROJE_KOKU = Path(__file__).resolve().parent.parent

# .env dosyası varsa ortam değişkenlerini oradan da oku (gizli bilgiler repoya girmez)
load_dotenv(PROJE_KOKU / ".env")
load_dotenv()

VARSAYILAN_DB = "nobetci.db"
VARSAYILAN_SAAT_DILIMI = "Europe/Istanbul"


def db_yolu() -> str:
    return os.environ.get("NOBETCI_DB", VARSAYILAN_DB)


def kural_klasoru() -> Path:
    return Path(os.environ.get("NOBETCI_KURALLAR", PROJE_KOKU / "rules"))


def saat_dilimi() -> ZoneInfo:
    """Yıl/saat dilimi bilgisi olmayan loglar ve panel gösterimi için yerel saat dilimi."""
    return ZoneInfo(os.environ.get("NOBETCI_SAAT_DILIMI", VARSAYILAN_SAAT_DILIMI))


def jwt_gizli_anahtar() -> str | None:
    return os.environ.get("NOBETCI_JWT_SECRET") or None


def cerez_guvenli() -> bool:
    """HTTPS arkasında çalışırken true yapılmalı (çerez sadece HTTPS ile gönderilir)."""
    return os.environ.get("NOBETCI_COOKIE_SECURE", "0").lower() in ("1", "true", "evet")


MAKS_YUKLEME_MB = int(os.environ.get("NOBETCI_MAKS_YUKLEME_MB", "20"))
