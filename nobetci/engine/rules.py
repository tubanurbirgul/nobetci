"""YAML kural dosyalarını okur ve doğrular.

Kural dosyası alanları (Türkçe anahtarlar):
  id, ad, aciklama, mitre, onem, tip, aktif, kosul, grupla, ozet
  esik tipi   : pencere_sn, esik, farkli (isteğe bağlı: farklı değer sayılacak alan)
  desen tipi  : desen: {alan, ifadeler}, birlestir_sn
  eslesme tipi: birlestir_sn
  saat tipi   : saat: {baslangic, bitis}, birlestir_sn
  sirali tipi : once: {kosul, en_az}, sonra: {kosul}, pencere_sn
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import time
from pathlib import Path
from typing import Any

import yaml

TIPLER = {"esik", "desen", "eslesme", "saat", "sirali"}
ONEMLER = {"dusuk": 1, "orta": 2, "yuksek": 3, "kritik": 4}
OLAY_ALANLARI = {"log_type", "event_type", "src_ip", "user", "actor", "host", "method", "path",
                 "status", "user_agent", "event_id", "group_name"}


class KuralHatasi(ValueError):
    pass


@dataclass
class Kural:
    id: str
    ad: str
    tip: str
    onem: str
    mitre: str
    kosul: dict[str, list[Any]]
    grupla: list[str]
    ozet: str
    aciklama: str = ""
    aktif: bool = True
    pencere_sn: int = 60
    esik: int = 1
    farkli: str | None = None
    birlestir_sn: int = 300
    desen_alan: str | None = None
    desenler: list[re.Pattern] = field(default_factory=list)
    saat_bas: time | None = None
    saat_bit: time | None = None
    once_kosul: dict[str, list[Any]] = field(default_factory=dict)
    once_en_az: int = 1
    sonra_kosul: dict[str, list[Any]] = field(default_factory=dict)
    dosya: str = ""

    @property
    def onem_derecesi(self) -> int:
        return ONEMLER[self.onem]


def _kosul_oku(ham: Any, nerede: str) -> dict[str, list[Any]]:
    if ham is None:
        return {}
    if not isinstance(ham, dict):
        raise KuralHatasi(f"{nerede}: 'kosul' bir sözlük olmalı")
    sonuc = {}
    for alan, deger in ham.items():
        if alan not in OLAY_ALANLARI:
            raise KuralHatasi(f"{nerede}: bilinmeyen alan '{alan}'")
        sonuc[alan] = deger if isinstance(deger, list) else [deger]
    return sonuc


def _saat(deger: Any, nerede: str) -> time:
    try:
        sa, dk = str(deger).split(":")
        return time(int(sa), int(dk))
    except ValueError as e:
        raise KuralHatasi(f"{nerede}: saat 'SS:DD' biçiminde olmalı ({deger})") from e


def _tamsayi(d: dict, anahtar: str, nerede: str, varsayilan: int | None = None) -> int:
    deger = d.get(anahtar, varsayilan)
    if not isinstance(deger, int) or isinstance(deger, bool) or deger <= 0:
        raise KuralHatasi(f"{nerede}: '{anahtar}' pozitif bir tam sayı olmalı")
    return deger


def kural_oku(yol: Path) -> Kural:
    nerede = yol.name
    try:
        d = yaml.safe_load(yol.read_text(encoding="utf-8"))
    except yaml.YAMLError as e:
        raise KuralHatasi(f"{nerede}: YAML okunamadı: {e}") from e
    if not isinstance(d, dict):
        raise KuralHatasi(f"{nerede}: kural bir sözlük olmalı")

    for zorunlu in ("id", "ad", "tip", "onem", "mitre", "ozet"):
        if not d.get(zorunlu):
            raise KuralHatasi(f"{nerede}: '{zorunlu}' alanı zorunlu")
    tip, onem = d["tip"], d["onem"]
    if tip not in TIPLER:
        secenekler = ", ".join(sorted(TIPLER))
        raise KuralHatasi(f"{nerede}: geçersiz tip '{tip}' (seçenekler: {secenekler})")
    if onem not in ONEMLER:
        raise KuralHatasi(f"{nerede}: geçersiz önem '{onem}' (seçenekler: {', '.join(ONEMLER)})")

    grupla = d.get("grupla", ["src_ip"])
    grupla = grupla if isinstance(grupla, list) else [grupla]
    for alan in grupla:
        if alan not in OLAY_ALANLARI:
            raise KuralHatasi(f"{nerede}: 'grupla' içinde bilinmeyen alan '{alan}'")

    k = Kural(
        id=str(d["id"]), ad=d["ad"], tip=tip, onem=onem, mitre=str(d["mitre"]),
        kosul=_kosul_oku(d.get("kosul"), nerede), grupla=grupla, ozet=d["ozet"],
        aciklama=d.get("aciklama", ""), aktif=bool(d.get("aktif", True)), dosya=nerede,
        birlestir_sn=_tamsayi(d, "birlestir_sn", nerede, 300),
    )

    if tip == "esik":
        k.pencere_sn = _tamsayi(d, "pencere_sn", nerede)
        k.esik = _tamsayi(d, "esik", nerede)
        k.farkli = d.get("farkli")
        if k.farkli is not None and k.farkli not in OLAY_ALANLARI:
            raise KuralHatasi(f"{nerede}: 'farkli' içinde bilinmeyen alan '{k.farkli}'")
    elif tip == "desen":
        desen = d.get("desen") or {}
        k.desen_alan = desen.get("alan")
        if k.desen_alan not in OLAY_ALANLARI:
            raise KuralHatasi(f"{nerede}: 'desen.alan' geçerli bir olay alanı olmalı")
        ifadeler = desen.get("ifadeler") or []
        if not ifadeler:
            raise KuralHatasi(f"{nerede}: 'desen.ifadeler' boş olamaz")
        try:
            k.desenler = [re.compile(i, re.IGNORECASE) for i in ifadeler]
        except re.error as e:
            raise KuralHatasi(f"{nerede}: geçersiz düzenli ifade: {e}") from e
    elif tip == "saat":
        saat = d.get("saat") or {}
        k.saat_bas = _saat(saat.get("baslangic"), nerede)
        k.saat_bit = _saat(saat.get("bitis"), nerede)
    elif tip == "sirali":
        once, sonra = d.get("once") or {}, d.get("sonra") or {}
        k.once_kosul = _kosul_oku(once.get("kosul"), nerede)
        k.sonra_kosul = _kosul_oku(sonra.get("kosul"), nerede)
        if not k.once_kosul or not k.sonra_kosul:
            raise KuralHatasi(f"{nerede}: sıralı kuralda 'once.kosul' ve 'sonra.kosul' zorunlu")
        k.once_en_az = _tamsayi(once, "en_az", nerede, 1)
        k.pencere_sn = _tamsayi(d, "pencere_sn", nerede)
    return k


def kurallari_yukle(klasor: Path, sadece_aktif: bool = True) -> list[Kural]:
    if not klasor.is_dir():
        raise KuralHatasi(f"kural klasörü bulunamadı: {klasor}")
    kurallar = [kural_oku(y) for y in sorted(klasor.glob("*.yaml"))]
    idler = [k.id for k in kurallar]
    tekrar = {i for i in idler if idler.count(i) > 1}
    if tekrar:
        raise KuralHatasi(f"aynı id birden fazla kuralda kullanılmış: {', '.join(sorted(tekrar))}")
    return [k for k in kurallar if k.aktif or not sadece_aktif]
