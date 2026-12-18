"""Tespit motoru: olayları kurallardan geçirip "vaka" (alarm adayı) üretir.

Motor veritabanından bağımsızdır; olay olarak `timestamp` ve kuralların kullandığı alanlara
sahip herhangi bir nesneyi kabul eder. Bu sayede testlerde kolayca kullanılır.

Gruplama: Aynı gruba (ör. aynı IP) ait ve birbirine yakın zamandaki olaylar tek bir vakada
birleştirilir. 60 başarısız giriş 60 ayrı alarm değil, tek bir alarm üretir.
"""

from __future__ import annotations

import html
from collections import Counter, defaultdict, deque
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, time
from urllib.parse import unquote_plus
from zoneinfo import ZoneInfo

from .rules import Kural


@dataclass
class Vaka:
    kural: Kural
    grup: tuple
    olaylar: list
    ek: dict = field(default_factory=dict)

    @property
    def ilk(self) -> datetime:
        return self.olaylar[0].timestamp

    @property
    def son(self) -> datetime:
        return self.olaylar[-1].timestamp

    @property
    def grup_anahtari(self) -> str:
        return "|".join(f"{a}={d if d is not None else '-'}"
                        for a, d in zip(self.kural.grupla, self.grup, strict=True))


# ---------------------------------------------------------------- yardımcılar

def coz(deger: str, tur: int = 3) -> str:
    """URL kodlamasını (çift kodlama dahil) ve HTML varlıklarını çözer, küçük harfe çevirir.

    "%2527" -> "%27" -> "'"  : saldırganların imza atlatmak için kullandığı çift kodlama
    """
    onceki = None
    for _ in range(tur):
        if deger == onceki:
            break
        onceki = deger
        deger = unquote_plus(deger)
    return html.unescape(deger).lower()


def _esit(olay_degeri, beklenen) -> bool:
    if isinstance(olay_degeri, str) and isinstance(beklenen, str):
        return olay_degeri.casefold() == beklenen.casefold()
    return olay_degeri == beklenen


def kosul_saglar(olay, kosul: dict[str, list]) -> bool:
    for alan, degerler in kosul.items():
        deger = getattr(olay, alan, None)
        if not any(_esit(deger, b) for b in degerler):
            return False
    return True


def _grup(olay, kural: Kural) -> tuple:
    return tuple(getattr(olay, a, None) for a in kural.grupla)


def _gruplara_ayir(olaylar: Iterable, kural: Kural) -> dict[tuple, list]:
    gruplar: dict[tuple, list] = defaultdict(list)
    for o in olaylar:
        gruplar[_grup(o, kural)].append(o)
    return gruplar


def _kumele(olaylar: Sequence, bosluk_sn: int) -> list[list]:
    """Zamana göre sıralı olayları, aralarındaki boşluk bosluk_sn'yi aşınca böler."""
    kumeler: list[list] = []
    for o in olaylar:
        if kumeler and (o.timestamp - kumeler[-1][-1].timestamp).total_seconds() <= bosluk_sn:
            kumeler[-1].append(o)
        else:
            kumeler.append([o])
    return kumeler


def _yerel_saat(ts: datetime, tz: ZoneInfo) -> time:
    return ts.replace(tzinfo=UTC).astimezone(tz).time()


def saat_araliginda(t: time, bas: time, bit: time) -> bool:
    """Gece yarısını aşan aralıkları da destekler (ör. 22:00-06:00)."""
    if bas <= bit:
        return bas <= t < bit
    return t >= bas or t < bit


# ---------------------------------------------------------------- kural tipleri

def _esik(kural: Kural, olaylar: list) -> list[Vaka]:
    vakalar = []
    for grup, liste in _gruplara_ayir(olaylar, kural).items():
        isaretli = [False] * len(liste)
        pencere: deque[int] = deque()
        sayac: Counter = Counter()
        son_isaret = -1
        for j, o in enumerate(liste):
            pencere.append(j)
            if kural.farkli:
                sayac[getattr(o, kural.farkli, None)] += 1
            while (o.timestamp - liste[pencere[0]].timestamp).total_seconds() > kural.pencere_sn:
                i = pencere.popleft()
                if kural.farkli:
                    anahtar = getattr(liste[i], kural.farkli, None)
                    sayac[anahtar] -= 1
                    if sayac[anahtar] == 0:
                        del sayac[anahtar]
            olcu = len(sayac) if kural.farkli else len(pencere)
            if olcu >= kural.esik:
                for i in range(max(pencere[0], son_isaret + 1), j + 1):
                    isaretli[i] = True
                son_isaret = j
        secilen = [o for o, isr in zip(liste, isaretli, strict=True) if isr]
        for kume in _kumele(secilen, kural.pencere_sn):
            ek = {}
            if kural.farkli:
                ek["farkli"] = len({getattr(o, kural.farkli, None) for o in kume})
            vakalar.append(Vaka(kural, grup, kume, ek))
    return vakalar


def _tekil_eslesme(kural: Kural, olaylar: list, ek_filtre) -> list[Vaka]:
    secilen = [o for o in olaylar if ek_filtre(o)]
    vakalar = []
    for grup, liste in _gruplara_ayir(secilen, kural).items():
        for kume in _kumele(liste, kural.birlestir_sn):
            vakalar.append(Vaka(kural, grup, kume))
    return vakalar


def _desen_filtresi(kural: Kural):
    def filtre(o) -> bool:
        deger = getattr(o, kural.desen_alan, None)
        if not deger:
            return False
        metin = coz(str(deger))
        return any(d.search(metin) for d in kural.desenler)
    return filtre


def _saat_filtresi(kural: Kural, tz: ZoneInfo):
    def filtre(o) -> bool:
        return saat_araliginda(_yerel_saat(o.timestamp, tz), kural.saat_bas, kural.saat_bit)
    return filtre


def _sirali(kural: Kural, olaylar: list) -> list[Vaka]:
    vakalar = []
    for grup, liste in _gruplara_ayir(olaylar, kural).items():
        onceler: deque = deque()
        for o in liste:
            while onceler and (
                    (o.timestamp - onceler[0].timestamp).total_seconds() > kural.pencere_sn):
                onceler.popleft()
            if kosul_saglar(o, kural.once_kosul):
                onceler.append(o)
            elif kosul_saglar(o, kural.sonra_kosul) and len(onceler) >= kural.once_en_az:
                vakalar.append(Vaka(kural, grup, [*onceler, o], {"once_sayi": len(onceler)}))
                onceler.clear()
    return vakalar


# ---------------------------------------------------------------- giriş noktası

def kural_calistir(kural: Kural, olaylar: Sequence, tz: ZoneInfo) -> list[Vaka]:
    """olaylar zamana göre sıralı olmalıdır."""
    if kural.tip == "sirali":
        ilgili = [o for o in olaylar
                  if kosul_saglar(o, kural.kosul)
                  and (kosul_saglar(o, kural.once_kosul) or kosul_saglar(o, kural.sonra_kosul))]
        return _sirali(kural, ilgili)

    ilgili = [o for o in olaylar if kosul_saglar(o, kural.kosul)]
    if kural.tip == "esik":
        return _esik(kural, ilgili)
    if kural.tip == "desen":
        return _tekil_eslesme(kural, ilgili, _desen_filtresi(kural))
    if kural.tip == "saat":
        return _tekil_eslesme(kural, ilgili, _saat_filtresi(kural, tz))
    if kural.tip == "eslesme":
        return _tekil_eslesme(kural, ilgili, lambda o: True)
    raise ValueError(f"bilinmeyen kural tipi: {kural.tip}")


class _Guvenli(dict):
    def __missing__(self, anahtar):
        return "?"


def ozet_yaz(vaka: Vaka, tz: ZoneInfo) -> str:
    ilk = vaka.olaylar[0]
    degerler = _Guvenli(
        sayi=len(vaka.olaylar),
        baslangic=_yerel_saat(vaka.ilk, tz).strftime("%H:%M:%S"),
        bitis=_yerel_saat(vaka.son, tz).strftime("%H:%M:%S"),
        **vaka.ek,
    )
    for alan in ("src_ip", "user", "actor", "host", "path", "group_name", "event_id"):
        deger = getattr(vaka.olaylar[-1], alan, None) or getattr(ilk, alan, None)
        if deger is not None:
            degerler[alan] = deger
    for alan, deger in zip(vaka.kural.grupla, vaka.grup, strict=True):
        if deger is not None:
            degerler[alan] = deger
    return vaka.kural.ozet.format_map(degerler)
