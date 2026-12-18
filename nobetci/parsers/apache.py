"""Apache / Nginx erişim logu okuyucusu (Common ve Combined Log Format)."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from .base import LogOkuyucu, OkumaBaglami, OlayKaydi, SatirHatasi, utc_naive
from .registry import kaydet

SATIR = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<authuser>\S+) \[(?P<ts>[^\]]+)\] "(?P<istek>[^"]*)" '
    r'(?P<status>\d{3}) (?P<boyut>\S+)(?: "(?P<referer>[^"]*)" "(?P<ua>[^"]*)")?'
)
ZAMAN = re.compile(
    r"^(?P<gun>\d{2})/(?P<ay>[A-Z][a-z]{2})/(?P<yil>\d{4}):(?P<saat>\d{2}):(?P<dk>\d{2}):"
    r"(?P<sn>\d{2}) (?P<isaret>[+-])(?P<osa>\d{2})(?P<odk>\d{2})$"
)
# strptime'daki %b sistem diline bağlı olabilir; ay adlarını kendimiz çeviriyoruz.
AYLAR = {a: i for i, a in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}


def zaman_coz(ts: str) -> datetime:
    m = ZAMAN.match(ts)
    if not m or m["ay"] not in AYLAR:
        raise SatirHatasi(f"zaman damgası tanınmadı: {ts}")
    fark = timedelta(hours=int(m["osa"]), minutes=int(m["odk"]))
    tz = timezone(fark if m["isaret"] == "+" else -fark)
    try:
        dt = datetime(int(m["yil"]), AYLAR[m["ay"]], int(m["gun"]), int(m["saat"]),
                      int(m["dk"]), int(m["sn"]), tzinfo=tz)
    except ValueError as e:
        raise SatirHatasi(str(e)) from e
    return utc_naive(dt)


@kaydet
class ApacheOkuyucu(LogOkuyucu):
    ad = "apache"
    log_type = "web"

    def tani(self, ilk_satirlar: list[str]) -> bool:
        return any(SATIR.match(s) for s in ilk_satirlar)

    def satir_oku(self, satir: str, satir_no: int, baglam: OkumaBaglami):
        m = SATIR.match(satir)
        if not m:
            raise SatirHatasi("erişim logu formatı tanınmadı")
        parcalar = m["istek"].split(" ")
        method, path = (parcalar[0], parcalar[1]) if len(parcalar) >= 2 else (None, None)
        ua = m["ua"] if m["ua"] not in (None, "-") else None
        user = m["authuser"] if m["authuser"] != "-" else None
        return OlayKaydi(
            timestamp=zaman_coz(m["ts"]), log_type="web", event_type="http_request", raw=satir,
            line_no=satir_no, src_ip=m["ip"], user=user, method=method, path=path,
            status=int(m["status"]), user_agent=ua,
        )
