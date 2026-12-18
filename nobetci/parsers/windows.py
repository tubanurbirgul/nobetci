"""Windows güvenlik olayları okuyucusu (sadeleştirilmiş CSV dışa aktarımı).

Beklenen başlık satırı:
    TimeCreated,EventID,Computer,TargetUserName,SubjectUserName,IpAddress,GroupName

TimeCreated yerel saattir ("2026-12-16 10:15:32"). Grup olaylarında (4728/4732/4756)
TargetUserName gruba eklenen hesabı, GroupName ise grubu gösterir. Not: Windows'un kendi
olay XML'inde bu olaylarda grup adı TargetUserName, üye ise MemberName alanındadır; gerçek
logları bu CSV'ye çeviren betik yazılırken bu eşleme yapılmalıdır (yol haritasında).
"""

from __future__ import annotations

import csv
from datetime import datetime
from pathlib import Path

from .base import (
    ILGISIZ,
    LogOkuyucu,
    OkumaBaglami,
    OkumaSonucu,
    OlayKaydi,
    SatirHatasi,
    yerelden_utc,
)
from .registry import kaydet

SUTUNLAR = ["TimeCreated", "EventID", "Computer", "TargetUserName", "SubjectUserName",
            "IpAddress", "GroupName"]

OLAY_TURLERI = {
    4624: "win_logon_success",
    4625: "win_logon_failed",
    4720: "win_user_created",
    4726: "win_user_deleted",
    4728: "win_group_member_added",  # genel güvenlik grubu
    4732: "win_group_member_added",  # yerel güvenlik grubu
    4756: "win_group_member_added",  # evrensel güvenlik grubu
}


def _bos(deger: str) -> str | None:
    deger = deger.strip()
    return None if deger in ("", "-") else deger


@kaydet
class WindowsOkuyucu(LogOkuyucu):
    ad = "windows"
    log_type = "windows"

    def tani(self, ilk_satirlar: list[str]) -> bool:
        return bool(ilk_satirlar) and ilk_satirlar[0].lstrip("\ufeff").startswith(
            "TimeCreated,EventID")

    def dosya_oku(self, yol: Path, baglam: OkumaBaglami) -> OkumaSonucu:
        sonuc = OkumaSonucu()
        with open(yol, encoding="utf-8-sig", errors="replace") as f:
            baslik = next(csv.reader([f.readline()]), [])
            if baslik[: len(SUTUNLAR)] != SUTUNLAR:
                raise SatirHatasi(f"beklenen CSV başlığı bulunamadı: {','.join(SUTUNLAR)}")
            for no, satir in enumerate(f, start=2):
                satir = satir.rstrip("\r\n")
                if satir.strip():
                    self._isle(satir, no, baglam, sonuc)
        return sonuc

    def satir_oku(self, satir: str, satir_no: int, baglam: OkumaBaglami):
        alanlar = next(csv.reader([satir]))
        if len(alanlar) < len(SUTUNLAR):
            raise SatirHatasi("eksik sütun")
        d = dict(zip(SUTUNLAR, alanlar, strict=False))
        try:
            zaman = datetime.strptime(d["TimeCreated"].strip(), "%Y-%m-%d %H:%M:%S")
            olay_no = int(d["EventID"])
        except ValueError as e:
            raise SatirHatasi(str(e)) from e
        olay_turu = OLAY_TURLERI.get(olay_no)
        if olay_turu is None:
            return ILGISIZ
        return OlayKaydi(
            timestamp=yerelden_utc(zaman, baglam.saat_dilimi), log_type="windows",
            event_type=olay_turu, raw=satir, line_no=satir_no, event_id=olay_no,
            host=_bos(d["Computer"]), user=_bos(d["TargetUserName"]),
            actor=_bos(d["SubjectUserName"]), src_ip=_bos(d["IpAddress"]),
            group_name=_bos(d["GroupName"]),
        )
