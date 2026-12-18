"""Tüm log okuyucularının ortak yapısı.

Her okuyucu (parser) bir satırı okur ve üç sonuçtan birini verir:
  * OlayKaydi  -> ortak formata çevrilmiş olay
  * ILGISIZ    -> format doğru ama güvenlik açısından ilgisiz (ör. "session opened")
  * SatirHatasi fırlatır -> satır bozuk veya tanınmıyor; atlanır ve sayılır
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo


class SatirHatasi(ValueError):
    """Satır okunamadı (bozuk veya beklenmeyen format)."""


ILGISIZ = object()


@dataclass
class OlayKaydi:
    """Ortak olay modeli. Zaman damgası her zaman UTC (saat dilimi bilgisi olmadan) tutulur."""

    timestamp: datetime
    log_type: str
    event_type: str
    raw: str
    line_no: int
    src_ip: str | None = None
    user: str | None = None
    actor: str | None = None
    host: str | None = None
    method: str | None = None
    path: str | None = None
    status: int | None = None
    user_agent: str | None = None
    event_id: int | None = None
    group_name: str | None = None


@dataclass
class OkumaBaglami:
    """Okuma sırasında gereken bilgiler.

    referans: Yıl bilgisi olmayan loglarda yılı tahmin etmek için kullanılan "dosyanın
              okunduğu an" (varsayılan: dosyanın değiştirilme zamanı).
    saat_dilimi: Saat dilimi bilgisi olmayan logların yazıldığı yerel saat dilimi.
    """

    referans: datetime
    saat_dilimi: ZoneInfo


@dataclass
class OkumaSonucu:
    olaylar: list[OlayKaydi] = field(default_factory=list)
    ilgisiz: int = 0
    hatali: int = 0
    hatali_ornekler: list[tuple[int, str]] = field(default_factory=list)

    @property
    def toplam(self) -> int:
        return len(self.olaylar) + self.ilgisiz + self.hatali


def utc_naive(dt: datetime) -> datetime:
    """Saat dilimli bir zamanı veritabanında saklanacak UTC (naive) zamana çevirir."""
    return dt.astimezone(UTC).replace(tzinfo=None)


def yerelden_utc(dt_naive: datetime, tz: ZoneInfo) -> datetime:
    return utc_naive(dt_naive.replace(tzinfo=tz))


def yil_tahmin_et(ay: int, gun: int, saat: str, baglam: OkumaBaglami) -> datetime:
    """Yılsız tarih için yıl tahmini (ör. auth.log'daki "Dec 16 10:15:32").

    Kural: Önce referans yılı denenir. Ortaya çıkan tarih referanstan bir günden fazla
    ileride kalıyorsa log geçen yıla aittir. Böylece Ocak ayında okunan bir dosyadaki
    Aralık satırları doğru olarak bir önceki yıla atanır (yılbaşı geçişi).
    """
    sa, dk, sn = (int(x) for x in saat.split(":"))
    ref = baglam.referans.astimezone(baglam.saat_dilimi)
    try:
        aday = datetime(ref.year, ay, gun, sa, dk, sn, tzinfo=baglam.saat_dilimi)
    except ValueError as e:  # 29 Şubat gibi geçersiz tarihler
        raise SatirHatasi(f"geçersiz tarih: {e}") from e
    if aday > ref + timedelta(days=1):
        aday = aday.replace(year=ref.year - 1)
    return utc_naive(aday)


class LogOkuyucu:
    """Yeni bir log türü eklemek için bu sınıftan türetip @kaydet ile kaydetmek yeterlidir."""

    ad: str = ""
    log_type: str = ""

    def tani(self, ilk_satirlar: list[str]) -> bool:
        """Dosyanın bu okuyucuya ait olup olmadığını ilk satırlardan tahmin eder."""
        raise NotImplementedError

    def satir_oku(self, satir: str, satir_no: int, baglam: OkumaBaglami):
        raise NotImplementedError

    def dosya_oku(self, yol: Path, baglam: OkumaBaglami) -> OkumaSonucu:
        sonuc = OkumaSonucu()
        with open(yol, encoding="utf-8", errors="replace") as f:
            for no, satir in enumerate(f, start=1):
                satir = satir.rstrip("\r\n")
                if not satir.strip():
                    continue
                self._isle(satir, no, baglam, sonuc)
        return sonuc

    def _isle(self, satir: str, no: int, baglam: OkumaBaglami, sonuc: OkumaSonucu) -> None:
        try:
            kayit = self.satir_oku(satir, no, baglam)
        except SatirHatasi:
            sonuc.hatali += 1
            if len(sonuc.hatali_ornekler) < 5:
                sonuc.hatali_ornekler.append((no, satir[:120]))
            return
        if kayit is ILGISIZ:
            sonuc.ilgisiz += 1
        else:
            sonuc.olaylar.append(kayit)
