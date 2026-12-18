"""Log okuyucuları. Yeni bir okuyucu modülü eklendiğinde buraya import edilmesi yeterlidir."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from . import apache, ssh, windows  # noqa: F401  (okuyucuları kayıt defterine ekler)
from .base import OkumaBaglami, OkumaSonucu, OlayKaydi, SatirHatasi
from .registry import OKUYUCULAR

__all__ = ["OKUYUCULAR", "OkumaBaglami", "OkumaSonucu", "OlayKaydi", "SatirHatasi",
           "okuyucu_bul", "dosya_oku"]


def okuyucu_bul(yol: Path, tur: str | None = None):
    if tur:
        if tur not in OKUYUCULAR:
            raise ValueError(f"bilinmeyen log türü: {tur} (seçenekler: {', '.join(OKUYUCULAR)})")
        return OKUYUCULAR[tur]
    with open(yol, encoding="utf-8", errors="replace") as f:
        ilk = [s.rstrip("\r\n") for _, s in zip(range(20), f, strict=False) if s.strip()]
    for okuyucu in OKUYUCULAR.values():
        if okuyucu.tani(ilk):
            return okuyucu
    raise ValueError(f"{yol.name}: log türü otomatik tanınamadı, --tur ile belirtin")


def dosya_oku(yol: Path, tz: ZoneInfo, tur: str | None = None,
              referans: datetime | None = None):
    """Dosyayı uygun okuyucuyla okur. Dönüş: (okuyucu, OkumaSonucu)."""
    okuyucu = okuyucu_bul(yol, tur)
    if referans is None:
        referans = datetime.fromtimestamp(yol.stat().st_mtime, tz=UTC)
    elif referans.tzinfo is None:
        referans = referans.replace(tzinfo=tz)
    return okuyucu, okuyucu.dosya_oku(yol, OkumaBaglami(referans=referans, saat_dilimi=tz))
