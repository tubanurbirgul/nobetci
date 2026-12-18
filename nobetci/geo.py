"""IP adresinden konum bilgisi.

Dürüstlük kuralı: Konum uydurulmaz.
  * İç ağ adresleri (10.x, 192.168.x ...) haritada gösterilmez.
  * Simülasyonun kullandığı belgelendirme/test blokları gerçek bir konuma sahip değildir.
    Bu adreslere, haritanın demo amaçlı çalışması için sabit bir "simüle konum" atanır ve
    sonuç her zaman simule=True olarak işaretlenir (arayüzde "Simüle konum" yazar).
  * Diğer adresler için konum bilinmiyor döner. (GeoLite2 desteği yol haritasında.)
"""

from __future__ import annotations

import hashlib
import ipaddress
from dataclasses import dataclass

SIMULE_BLOKLAR = [ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "100.64.0.0/10")]

# (ülke, enlem, boylam) – ülkelerin yaklaşık merkez noktaları
SIMULE_ULKELER = [
    ("Almanya", 51.2, 10.4), ("Hollanda", 52.1, 5.3), ("ABD", 39.8, -98.6),
    ("Çin", 35.9, 104.2), ("Rusya", 61.5, 105.3), ("Brezilya", -14.2, -51.9),
    ("Hindistan", 20.6, 79.0), ("Vietnam", 14.1, 108.3), ("Romanya", 45.9, 25.0),
    ("Fransa", 46.2, 2.2), ("Birleşik Krallık", 54.0, -2.0), ("Güney Kore", 36.5, 127.9),
    ("Endonezya", -0.8, 113.9), ("Ukrayna", 48.4, 31.2), ("Türkiye", 39.0, 35.2),
]


@dataclass
class Konum:
    tur: str  # "ic_ag", "simule", "bilinmiyor"
    ulke: str | None = None
    enlem: float | None = None
    boylam: float | None = None

    @property
    def simule(self) -> bool:
        return self.tur == "simule"

    def sozluk(self) -> dict:
        return {"tur": self.tur, "ulke": self.ulke, "enlem": self.enlem, "boylam": self.boylam,
                "simule": self.simule}


def konum_bul(ip: str | None) -> Konum:
    if not ip:
        return Konum("bilinmiyor")
    try:
        adres = ipaddress.ip_address(ip)
    except ValueError:
        return Konum("bilinmiyor")
    if any(adres in b for b in SIMULE_BLOKLAR):
        ozet = hashlib.sha256(ip.encode()).digest()
        ulke, enlem, boylam = SIMULE_ULKELER[ozet[0] % len(SIMULE_ULKELER)]
        # Aynı ülkedeki noktalar üst üste binmesin diye küçük, sabit bir kaydırma
        enlem += (ozet[1] - 128) / 64
        boylam += (ozet[2] - 128) / 64
        return Konum("simule", ulke, round(enlem, 3), round(boylam, 3))
    if adres.is_private or adres.is_loopback or adres.is_link_local:
        return Konum("ic_ag", "İç ağ")
    return Konum("bilinmiyor")
