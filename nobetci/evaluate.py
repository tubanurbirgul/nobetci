"""Tespit doğruluğunun ölçümü.

A) Simülasyon (etiketli): Simülatörün cevap anahtarı ile alarmlar karşılaştırılır.
   * Bir alarm, kanıt satırları o kuralı bekleyen bir senaryoyla örtüşüyorsa DOĞRU sayılır.
   * Bir senaryo, onu yakalaması beklenen kuraldan en az bir alarm aldıysa YAKALANDI sayılır.
   precision = doğru alarm / tüm alarmlar,  recall = yakalanan senaryo / beklenen senaryo

B) Gerçek veri (etiketsiz): Cevap anahtarı olmadığı için kural başına rastgele örneklenen
   alarmlar elle "D" (doğru) / "Y" (yanlış) olarak işaretlenir ve tahmini precision hesaplanır.
"""

from __future__ import annotations

import csv
import json
import random
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from .engine import Kural
from .models import Alert, LogSource


@dataclass
class KuralOlcumu:
    kural_id: str
    ad: str
    alarm: int = 0
    dogru: int = 0
    beklenen: int = 0
    yakalanan: int = 0
    kacirilanlar: list[str] = field(default_factory=list)
    yanlis_alarmlar: list[str] = field(default_factory=list)

    @property
    def yanlis(self) -> int:
        return self.alarm - self.dogru

    @property
    def precision(self) -> float | None:
        return self.dogru / self.alarm if self.alarm else None

    @property
    def recall(self) -> float | None:
        return self.yakalanan / self.beklenen if self.beklenen else None


def etiketleri_oku(yol: Path) -> dict:
    return json.loads(yol.read_text(encoding="utf-8"))


def _alarm_satirlari(alarm: Alert, kaynak_adlari: dict[int, str]) -> set[tuple[str, int]]:
    return {(kaynak_adlari[e.source_id], e.line_no) for e in alarm.events
            if e.source_id in kaynak_adlari}


def simulasyon_olc(oturum: Session, etiketler: dict, kurallar: list[Kural]) -> list[KuralOlcumu]:
    hashler = set(etiketler["meta"].get("sha256", {}).values())
    sorgu = select(LogSource)
    if hashler:
        sorgu = sorgu.where(LogSource.sha256.in_(hashler))
    kaynak_adlari = {k.id: k.name for k in oturum.scalars(sorgu)}

    senaryolar = etiketler["senaryolar"]
    satir_senaryo: dict[tuple[str, int], str] = {}
    senaryo_satirlari: dict[str, set[tuple[str, int]]] = {}
    for s in senaryolar:
        satirlar = {(d, n) for d, liste in s["satirlar"].items() for n in liste}
        senaryo_satirlari[s["id"]] = satirlar
        for st in satirlar:
            satir_senaryo[st] = s["id"]
    ad = {s["id"]: f"{s['id']} {s['ad']}" for s in senaryolar}

    alarmlar_kural: dict[str, list[set]] = defaultdict(list)
    for alarm in oturum.scalars(select(Alert)):
        satirlar = _alarm_satirlari(alarm, kaynak_adlari)
        if satirlar:
            alarmlar_kural[alarm.rule_id].append(satirlar)

    sonuclar = []
    for kural in kurallar:
        o = KuralOlcumu(kural.id, kural.ad)
        bekleyenler = [s for s in senaryolar if kural.id in s["beklenen_kurallar"]]
        alarmlar = alarmlar_kural.get(kural.id, [])
        o.alarm = len(alarmlar)
        for satirlar in alarmlar:
            if any(satirlar & senaryo_satirlari[s["id"]] for s in bekleyenler):
                o.dogru += 1
            else:
                kaynaklar = sorted({satir_senaryo.get(st, "") for st in satirlar} - {""})
                o.yanlis_alarmlar.append(
                    ", ".join(ad[k] for k in kaynaklar) if kaynaklar else "normal trafik")
        o.beklenen = len(bekleyenler)
        for s in bekleyenler:
            if any(satirlar & senaryo_satirlari[s["id"]] for satirlar in alarmlar):
                o.yakalanan += 1
            else:
                o.kacirilanlar.append(ad[s["id"]])
        sonuclar.append(o)
    return sonuclar


def toplam(olcumler: list[KuralOlcumu]) -> KuralOlcumu:
    t = KuralOlcumu("TOPLAM", "Tüm kurallar")
    for o in olcumler:
        t.alarm += o.alarm
        t.dogru += o.dogru
        t.beklenen += o.beklenen
        t.yakalanan += o.yakalanan
    return t


def _yuzde(x: float | None) -> str:
    return "-" if x is None else f"{x:.2f}"


def markdown_tablo(olcumler: list[KuralOlcumu]) -> str:
    satirlar = [
        "| Kural | Alarm | Doğru | Yanlış | Precision | Recall | Not |",
        "|---|---:|---:|---:|---:|---:|---|",
    ]
    for o in [*olcumler, toplam(olcumler)]:
        notlar = [f"Kaçırılan: {k}" for k in o.kacirilanlar]
        notlar += [f"Yanlış alarm: {y}" for y in o.yanlis_alarmlar]
        ad = f"**{o.ad}**" if o.kural_id == "TOPLAM" else f"`{o.kural_id}`"
        satirlar.append(f"| {ad} | {o.alarm} | {o.dogru} | {o.yanlis} | {_yuzde(o.precision)} | "
                        f"{_yuzde(o.recall)} | {'; '.join(notlar)} |")
    return "\n".join(satirlar) + "\n"


# ---------------------------------------------------------------- B) gerçek veri

ORNEK_SUTUNLARI = ["alarm_id", "kural", "onem", "src_ip", "ilk_gorulme", "olay_sayisi", "ozet",
                   "ornek_kanit", "karar"]


def ornekle(oturum: Session, cikti: Path, adet: int = 20, seed: int = 7,
            haric_hashler: set[str] | None = None) -> int:
    """Her kuraldan en fazla `adet` alarmı rastgele seçip elle değerlendirme için CSV'ye yazar."""
    haric = set(oturum.scalars(select(LogSource.id).where(
        LogSource.sha256.in_(haric_hashler or set()))))
    r = random.Random(seed)
    kural_alarmlari: dict[str, list[Alert]] = defaultdict(list)
    for alarm in oturum.scalars(select(Alert).order_by(Alert.id)):
        if alarm.events and all(e.source_id not in haric for e in alarm.events):
            kural_alarmlari[alarm.rule_id].append(alarm)
    yazilan = 0
    with open(cikti, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(ORNEK_SUTUNLARI)
        for kural_id in sorted(kural_alarmlari):
            liste = kural_alarmlari[kural_id]
            for a in r.sample(liste, min(adet, len(liste))):
                w.writerow([a.id, a.rule_id, a.severity, a.src_ip or "", a.first_seen.isoformat(),
                            a.event_count, a.summary, a.events[0].raw[:300], ""])
                yazilan += 1
    return yazilan


def ornek_olc(yol: Path) -> list[tuple[str, int, int, float | None]]:
    """Elle işaretlenmiş örnek CSV'sinden kural başına (kural, D, Y, tahmini precision)."""
    sayac: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    with open(yol, encoding="utf-8-sig") as f:
        for satir in csv.DictReader(f):
            karar = (satir.get("karar") or "").strip().upper()
            if karar in ("D", "Y"):
                sayac[satir["kural"]][0 if karar == "D" else 1] += 1
    return [(k, d, y, d / (d + y) if d + y else None) for k, (d, y) in sorted(sayac.items())]
