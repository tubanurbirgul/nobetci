"""Linux auth.log (sshd) okuyucusu.

Desteklenen satır başlıkları:
  Klasik syslog : "Dec 16 10:15:32 web01 sshd[1234]: ..."   (yıl ve saat dilimi yok)
  ISO 8601      : "2026-12-16T10:15:32.123+03:00 web01 sshd[1234]: ..."
"""

from __future__ import annotations

import re
from datetime import datetime

from .base import (
    ILGISIZ,
    LogOkuyucu,
    OkumaBaglami,
    OlayKaydi,
    SatirHatasi,
    utc_naive,
    yil_tahmin_et,
)
from .registry import kaydet

AYLAR = {a: i for i, a in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}

KLASIK = re.compile(
    r"^(?P<ay>[A-Z][a-z]{2}) +(?P<gun>\d{1,2}) (?P<saat>\d{2}:\d{2}:\d{2}) "
    r"(?P<host>\S+) (?P<proc>[\w./-]+)(?:\[\d+\])?: (?P<mesaj>.*)$"
)
ISO = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})) "
    r"(?P<host>\S+) (?P<proc>[\w./-]+)(?:\[\d+\])?: (?P<mesaj>.*)$"
)

IP = r"(?P<ip>[0-9a-fA-F:.]+)"
MESAJLAR = [
    (re.compile(rf"^Failed (?:password|publickey) for invalid user (?P<user>\S*) from {IP}"),
     "ssh_failed"),
    (re.compile(rf"^Failed (?:password|publickey) for (?P<user>\S+) from {IP}"), "ssh_failed"),
    (re.compile(rf"^Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) "
                rf"from {IP}"), "ssh_success"),
    (re.compile(rf"^Invalid user (?P<user>\S*) from {IP}"), "ssh_invalid_user"),
]


@kaydet
class SSHOkuyucu(LogOkuyucu):
    ad = "ssh"
    log_type = "ssh"

    def tani(self, ilk_satirlar: list[str]) -> bool:
        return any((KLASIK.match(s) or ISO.match(s)) and "sshd" in s for s in ilk_satirlar)

    def satir_oku(self, satir: str, satir_no: int, baglam: OkumaBaglami):
        m = KLASIK.match(satir)
        if m:
            ay = AYLAR.get(m["ay"])
            if ay is None:
                raise SatirHatasi("bilinmeyen ay")
            zaman = yil_tahmin_et(ay, int(m["gun"]), m["saat"], baglam)
        else:
            m = ISO.match(satir)
            if not m:
                raise SatirHatasi("syslog başlığı tanınmadı")
            try:
                zaman = utc_naive(datetime.fromisoformat(m["ts"].replace("Z", "+00:00")))
            except ValueError as e:
                raise SatirHatasi(str(e)) from e

        if not m["proc"].startswith("sshd"):
            return ILGISIZ

        for desen, olay_turu in MESAJLAR:
            mm = desen.match(m["mesaj"])
            if mm:
                return OlayKaydi(
                    timestamp=zaman, log_type="ssh", event_type=olay_turu, raw=satir,
                    line_no=satir_no, src_ip=mm["ip"], user=mm["user"] or None, host=m["host"],
                )
        return ILGISIZ
