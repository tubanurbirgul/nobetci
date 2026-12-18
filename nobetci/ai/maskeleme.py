"""Dış bir yapay zekâ servisine gitmeden önce kişisel ve kuruma özel verileri maskeler.

Değerler tutarlı yer tutucularla değiştirilir ([IP_1], [KULLANICI_2], [SUNUCU_1], [EPOSTA_1]).
Aynı değer her yerde aynı yer tutucuyu alır, böylece model "aynı IP önce denedi sonra girdi"
gibi ilişkileri yine kurabilir. Cevap geldikten sonra yer tutucular yerelde gerçek değerlere
geri çevrilir; gerçek değerler bu makineden hiç çıkmaz.

root, admin, Administrator gibi her sistemde bulunan genel hesap adları maskelenmez: kişiye ait
değildirler ve saldırının anlamı için önemlidirler (root'a brute-force farklı bir risktir).
"""

from __future__ import annotations

import ipaddress
import re

GENEL_HESAPLAR = {
    "root", "admin", "administrator", "guest", "test", "user", "oracle", "postgres", "mysql",
    "ubuntu", "pi", "ftp", "www-data", "nobody", "support", "system", "-",
}

IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
IPV6 = re.compile(r"(?<![\w:])[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}(?![\w:])")
EPOSTA = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
YER_TUTUCU = re.compile(r"\[(IP|KULLANICI|SUNUCU|EPOSTA)_\d+\]")


class Maskeleyici:
    def __init__(self, kullanicilar=(), sunucular=()):
        self._ileri: dict[str, str] = {}
        self._geri: dict[str, str] = {}
        self._sayac: dict[str, int] = {}
        # Bilinen kullanıcı ve sunucu adları metinde serbestçe geçebilir; uzun olan önce
        # aranır ki "ayse" adı "ayse.k" içindeki parçayı bozmasın.
        self._adlar: list[tuple[str, str]] = []
        for tur, degerler in (("KULLANICI", kullanicilar), ("SUNUCU", sunucular)):
            for d in {str(x) for x in degerler if x}:
                if d.lower() not in GENEL_HESAPLAR and len(d) >= 2:
                    self._adlar.append((d, tur))
        self._adlar.sort(key=lambda x: -len(x[0]))

    def _yer_tutucu(self, deger: str, tur: str) -> str:
        if deger not in self._ileri:
            self._sayac[tur] = self._sayac.get(tur, 0) + 1
            yt = f"[{tur}_{self._sayac[tur]}]"
            self._ileri[deger], self._geri[yt] = yt, deger
        return self._ileri[deger]

    def _ip(self, m: re.Match) -> str:
        try:
            ipaddress.ip_address(m.group(0))
        except ValueError:
            return m.group(0)  # sürüm numarası gibi IP olmayan değerler
        return self._yer_tutucu(m.group(0), "IP")

    def maskele(self, metin: str | None) -> str:
        if not metin:
            return metin or ""
        metin = EPOSTA.sub(lambda m: self._yer_tutucu(m.group(0), "EPOSTA"), metin)
        metin = IPV4.sub(self._ip, metin)
        metin = IPV6.sub(self._ip, metin)
        for ad, tur in self._adlar:
            desen = re.compile(rf"(?<![\w.-]){re.escape(ad)}(?![\w-])", re.IGNORECASE)
            metin = desen.sub(lambda _m, ad=ad, tur=tur: self._yer_tutucu(ad, tur), metin)
        return metin

    def geri_ac(self, metin: str) -> str:
        return YER_TUTUCU.sub(lambda m: self._geri.get(m.group(0), m.group(0)), metin)

    @property
    def tablo(self) -> dict[str, str]:
        """Yer tutucu -> gerçek değer (sadece yerelde gösterim için)."""
        return dict(self._geri)

    def sizinti(self, metin: str) -> list[str]:
        """Maskelenmiş metinde hâlâ geçen gerçek değerler (test ve ölçüm için)."""
        return [d for d in self._ileri
                if re.search(rf"(?<![\w.-]){re.escape(d)}(?![\w-]|\.\d)", metin, re.IGNORECASE)]
