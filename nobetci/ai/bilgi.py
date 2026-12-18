"""Bilgi tabanı ve arama (RAG'deki "retrieval" adımı).

Bilgi tabanı küçük olduğu için vektör veritabanı yerine BM25 kullanılır: bağımlılık yoktur,
sonuçlar açıklanabilir ve testle ölçülebilir. Türkçe ekler için kelimenin ilk 5 harfi kök
kabul edilir (F5 kök bulma; Türkçe bilgi erişiminde bilinen basit ve etkili bir yöntem).

Arama hibrittir: alarmın MITRE kimliği biliniyorsa o teknik (ve üst tekniği) her zaman ilk
sıraya konur, kalan yerler metin benzerliğiyle doldurulur.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

import yaml

BILGI_DOSYASI = Path(__file__).parent / "bilgi" / "mitre_teknikleri.yaml"
KOK_UZUNLUGU = 5
DURAK = {
    "ve", "ile", "bir", "bu", "da", "de", "icin", "gibi", "veya", "olarak", "olan", "ya", "ki",
    "cok", "her", "daha", "en", "ne", "mi", "the", "of", "and", "or", "to", "a", "in",
}
_TR = str.maketrans({"ç": "c", "ğ": "g", "ı": "i", "ö": "o", "ş": "s", "ü": "u", "â": "a"})


def kelimeler(metin: str) -> list[str]:
    """Metni arama için normalize edilmiş köklere ayırır."""
    metin = metin.replace("I", "ı").replace("İ", "i").lower().translate(_TR)
    return [k[:KOK_UZUNLUGU] for k in re.findall(r"[a-z0-9]+", metin)
            if k not in DURAK and len(k) > 1]


@dataclass
class Teknik:
    id: str
    ad: str
    taktik: str
    ozet: str
    belirtiler: list[str] = field(default_factory=list)
    yanlis_alarm: list[str] = field(default_factory=list)
    mudahale: list[str] = field(default_factory=list)
    onlem: list[str] = field(default_factory=list)
    url: str = ""

    @property
    def ust(self) -> str | None:
        return self.id.split(".")[0] if "." in self.id else None

    def metin(self) -> str:
        """Modele bağlam olarak verilen düz metin."""
        def liste(baslik, ogeler):
            return f"{baslik}:\n" + "\n".join(f"- {o}" for o in ogeler) if ogeler else ""
        parcalar = [f"[{self.id}] {self.ad} (Taktik: {self.taktik})", self.ozet.strip(),
                    liste("Belirtiler", self.belirtiler),
                    liste("Olası yanlış alarm nedenleri", self.yanlis_alarm),
                    liste("Müdahale adımları", self.mudahale), liste("Önlemler", self.onlem)]
        return "\n".join(p for p in parcalar if p)

    def sozluk(self) -> dict:
        return {"id": self.id, "ad": self.ad, "taktik": self.taktik, "url": self.url}


class BilgiTabani:
    def __init__(self, teknikler: list[Teknik], k1: float = 1.5, b: float = 0.75):
        self.teknikler = teknikler
        self.idler = {t.id: t for t in teknikler}
        self.k1, self.b = k1, b
        # Ad alanı iki kez sayılır: başlıktaki kelimeler daha belirleyicidir.
        self._belgeler = [Counter(kelimeler(f"{t.ad} {t.ad} {t.taktik} {t.metin()}"))
                          for t in teknikler]
        self._uzunluk = [sum(b.values()) for b in self._belgeler]
        self._ort = sum(self._uzunluk) / max(1, len(self._uzunluk))
        sayac = Counter(k for b in self._belgeler for k in b)
        n = len(teknikler)
        self._idf = {k: math.log(1 + (n - d + 0.5) / (d + 0.5)) for k, d in sayac.items()}

    def puanla(self, sorgu: str) -> list[tuple[Teknik, float]]:
        terimler = kelimeler(sorgu)
        sonuc = []
        for teknik, belge, uzunluk in zip(self.teknikler, self._belgeler, self._uzunluk,
                                          strict=True):
            puan = 0.0
            for t in terimler:
                f = belge.get(t, 0)
                if f:
                    puan += self._idf[t] * f * (self.k1 + 1) / (
                        f + self.k1 * (1 - self.b + self.b * uzunluk / self._ort))
            sonuc.append((teknik, puan))
        return sorted(sonuc, key=lambda x: -x[1])

    def ara(self, sorgu: str, mitre: str | None = None, k: int = 3) -> list[Teknik]:
        """Sorguya en uygun k tekniği döndürür; mitre verilmişse o teknik ve üstü öncelikli."""
        secilen: list[Teknik] = []
        if mitre and mitre in self.idler:
            secilen.append(self.idler[mitre])
            ust = self.idler[mitre].ust
            if ust and ust in self.idler:
                secilen.append(self.idler[ust])
        for teknik, puan in self.puanla(sorgu):
            if len(secilen) >= k:
                break
            if puan > 0 and teknik not in secilen:
                secilen.append(teknik)
        return secilen[:k]


@lru_cache(maxsize=4)
def bilgi_tabani(yol: Path = BILGI_DOSYASI) -> BilgiTabani:
    veri = yaml.safe_load(yol.read_text(encoding="utf-8"))
    return BilgiTabani([Teknik(**{k: v.strip() if isinstance(v, str) else v
                                  for k, v in kayit.items()}) for kayit in veri])
