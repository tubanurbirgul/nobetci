"""Veritabanıyla çalışan iş akışları: log yükleme ve tespit."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from sqlalchemy import select
from sqlalchemy.orm import Session

from .engine import Kural, Vaka, kural_calistir, kurallari_yukle, ozet_yaz
from .models import Alert, AuditLog, Event, LogSource, RuleOverride, User
from .parsers import OkumaSonucu, dosya_oku


@dataclass
class YuklemeSonucu:
    kaynak: LogSource | None
    okuma: OkumaSonucu | None
    zaten_yuklu: bool = False


def dosya_ozeti(yol: Path) -> str:
    h = hashlib.sha256()
    with open(yol, "rb") as f:
        for parca in iter(lambda: f.read(1 << 16), b""):
            h.update(parca)
    return h.hexdigest()


def log_yukle(oturum: Session, yol: Path, tz: ZoneInfo, tur: str | None = None,
              referans: datetime | None = None, ad: str | None = None) -> YuklemeSonucu:
    """Log dosyasını okuyup olayları veritabanına yazar.

    Aynı dosya (aynı içerik) ikinci kez yüklenmez; olaylar çoğalmaz.
    """
    ozet = dosya_ozeti(yol)
    mevcut = oturum.scalar(select(LogSource).where(LogSource.sha256 == ozet))
    if mevcut:
        return YuklemeSonucu(mevcut, None, zaten_yuklu=True)

    okuyucu, sonuc = dosya_oku(yol, tz, tur, referans)
    kaynak = LogSource(
        name=ad or yol.name, log_type=okuyucu.log_type, sha256=ozet, total_lines=sonuc.toplam,
        parsed_lines=len(sonuc.olaylar), ignored_lines=sonuc.ilgisiz, bad_lines=sonuc.hatali,
    )
    oturum.add(kaynak)
    oturum.flush()
    oturum.add_all(Event(source_id=kaynak.id, **vars(o)) for o in sonuc.olaylar)
    oturum.commit()
    return YuklemeSonucu(kaynak, sonuc)


@dataclass
class TespitSonucu:
    yeni: int = 0
    guncellenen: int = 0
    degismeyen: int = 0
    kural_basina: dict[str, int] = field(default_factory=dict)
    yeni_alarmlar: list[Alert] = field(default_factory=list)


def kurallari_getir(oturum: Session, klasor: Path, sadece_aktif: bool = True) -> list[Kural]:
    """YAML kurallarını yükler ve panelden yapılan değişiklikleri (RuleOverride) uygular."""
    kurallar = kurallari_yukle(klasor, sadece_aktif=False)
    ayarlar = {r.rule_id: r for r in oturum.scalars(select(RuleOverride))}
    for k in kurallar:
        r = ayarlar.get(k.id)
        if r is None:
            continue
        if r.active is not None:
            k.aktif = r.active
        if r.threshold is not None and k.tip == "esik":
            k.esik = r.threshold
        if r.window_sec is not None and k.tip in ("esik", "sirali"):
            k.pencere_sn = r.window_sec
    return [k for k in kurallar if k.aktif or not sadece_aktif]


def parmak_izi(vaka: Vaka) -> str:
    """Alarmın kimliği: kural + grup + başlangıç zamanı.

    Tespit tekrar çalıştırıldığında aynı vaka aynı parmak izini üretir; böylece alarm
    çoğalmaz, analistin verdiği durum (ör. "inceleniyor") korunur.
    """
    metin = f"{vaka.kural.id}|{vaka.grup_anahtari}|{vaka.ilk.isoformat()}"
    return hashlib.sha256(metin.encode()).hexdigest()[:32]


def _en_cok(olaylar: list, alan: str) -> str | None:
    degerler = [getattr(o, alan) for o in olaylar if getattr(o, alan)]
    return max(set(degerler), key=degerler.count) if degerler else None


def tespit_et(oturum: Session, kurallar: list[Kural], tz: ZoneInfo) -> TespitSonucu:
    olaylar = list(oturum.scalars(select(Event).order_by(Event.timestamp, Event.id)))
    mevcut = {a.fingerprint: a for a in oturum.scalars(select(Alert))}
    sonuc = TespitSonucu()

    for kural in kurallar:
        vakalar = kural_calistir(kural, olaylar, tz)
        sonuc.kural_basina[kural.id] = len(vakalar)
        for vaka in vakalar:
            iz = parmak_izi(vaka)
            alarm = mevcut.get(iz)
            if alarm is None:
                alarm = Alert(fingerprint=iz, rule_id=kural.id, status="acik")
                oturum.add(alarm)
                mevcut[iz] = alarm
                sonuc.yeni += 1
                sonuc.yeni_alarmlar.append(alarm)
            elif alarm.last_seen == vaka.son and alarm.event_count == len(vaka.olaylar):
                sonuc.degismeyen += 1  # yeni kanıt yok; gereksiz yazma yapma
                continue
            else:
                sonuc.guncellenen += 1
            grup = dict(zip(kural.grupla, vaka.grup, strict=True))
            alarm.rule_name = kural.ad
            alarm.severity = kural.onem
            alarm.mitre = kural.mitre
            alarm.group_key = vaka.grup_anahtari
            alarm.src_ip = grup.get("src_ip") or _en_cok(vaka.olaylar, "src_ip")
            alarm.user = grup.get("user") or _en_cok(vaka.olaylar, "user")
            alarm.first_seen = vaka.ilk
            alarm.last_seen = vaka.son
            alarm.event_count = len(vaka.olaylar)
            alarm.summary = ozet_yaz(vaka, tz)
            alarm.events = list(vaka.olaylar)
    oturum.commit()
    return sonuc


def denetim_yaz(oturum: Session, kullanici: User | None, islem: str, hedef: str | None = None,
                detay: str | None = None, ip: str | None = None) -> None:
    """Denetim kaydına bir satır ekler (commit çağıranın sorumluluğundadır)."""
    oturum.add(AuditLog(user_id=kullanici.id if kullanici else None,
                        username=kullanici.username if kullanici else None,
                        action=islem, target=hedef, detail=detay, ip=ip))
