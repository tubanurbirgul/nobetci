"""Canlı mod: simülasyon loglarını hızlandırılmış gerçek zamanda veritabanına akıtır.

Her adımda simüle saat ilerler, o ana kadarki olaylar eklenir, tespit çalışır ve yeni alarmlar
WebSocket ile panele gönderilir. Uzun sessiz aralıklar atlanır, böylece bir günlük veri
birkaç dakikada akar ve saldırı başladıktan birkaç saniye sonra alarm panele düşer.
"""

from __future__ import annotations

import random
import tempfile
import threading
import uuid
from datetime import date, datetime, timedelta
from pathlib import Path

from sqlalchemy.orm import Session

from .. import config
from ..models import Event, LogSource, motor_olustur
from ..parsers import dosya_oku
from ..services import kurallari_getir, tespit_et
from ..simulator import simule_et
from .soket import ODA, alarmlari_yayinla, socketio

ADIM_SN = 0.5  # gerçek zamanda adım aralığı


class CanliAkis:
    def __init__(self, db_yolu: str, kural_klasoru: Path, hiz: int = 300):
        self.db_yolu = db_yolu
        self.kural_klasoru = kural_klasoru
        self.hiz = hiz
        self._kilit = threading.Lock()
        self._dur = threading.Event()
        self.calisiyor = False
        self._olaylar: list = []
        self._sira = 0
        self._kaynak_id: int | None = None
        self.saat: datetime | None = None
        self.alarm_sayisi = 0

    # ------------------------------------------------------------ durum

    def durum(self) -> dict:
        toplam = len(self._olaylar)
        return {
            "calisiyor": self.calisiyor, "hiz": self.hiz,
            "islenen": self._sira, "toplam": toplam,
            "ilerleme": round(self._sira / toplam, 3) if toplam else 0,
            "simule_saat": self.saat.isoformat() + "Z" if self.saat else None,
            "yeni_alarm": self.alarm_sayisi,
        }

    # ------------------------------------------------------------ hazırlık

    def hazirla(self, seed: int | None = None, tarih: date | None = None) -> None:
        """Bugünün tarihiyle yeni bir simülasyon üretir ve olayları sıraya dizer."""
        tz = config.saat_dilimi()
        tarih = tarih or datetime.now(tz).date()
        seed = seed if seed is not None else random.SystemRandom().randint(1, 10**6)
        with tempfile.TemporaryDirectory(prefix="nobetci_canli_") as klasor:
            etiket = simule_et(Path(klasor), seed=seed, tarih=tarih, tz=tz)
            referans = datetime.fromisoformat(etiket["meta"]["referans_tarih"]).replace(tzinfo=tz)
            olaylar = []
            for ad in etiket["meta"]["dosyalar"]:
                _, sonuc = dosya_oku(Path(klasor) / ad, tz, referans=referans)
                olaylar.extend(sonuc.olaylar)
        olaylar.sort(key=lambda o: o.timestamp)
        with Session(motor_olustur(self.db_yolu)) as oturum:
            kaynak = LogSource(name=f"canlı akış {tarih.isoformat()} (simülasyon, seed={seed})",
                               log_type="karma", sha256=f"canli-{uuid.uuid4().hex}",
                               total_lines=len(olaylar), parsed_lines=len(olaylar))
            oturum.add(kaynak)
            oturum.commit()
            self._kaynak_id = kaynak.id
        self._olaylar, self._sira, self.alarm_sayisi = olaylar, 0, 0
        self.saat = olaylar[0].timestamp - timedelta(seconds=1) if olaylar else None

    # ------------------------------------------------------------ adım

    def adim(self, gercek_sn: float = ADIM_SN) -> int:
        """Simüle saati ilerletir, yeni olayları ekler, tespit çalıştırır. Eklenen olay sayısı."""
        if self._sira >= len(self._olaylar):
            return 0
        hedef = self.saat + timedelta(seconds=gercek_sn * self.hiz)
        siradaki = self._olaylar[self._sira].timestamp
        if siradaki > hedef:  # sessiz aralığı atla
            hedef = siradaki
        yeni = []
        while self._sira < len(self._olaylar) and self._olaylar[self._sira].timestamp <= hedef:
            yeni.append(self._olaylar[self._sira])
            self._sira += 1
        self.saat = hedef
        with Session(motor_olustur(self.db_yolu)) as oturum:
            oturum.add_all(Event(source_id=self._kaynak_id, **vars(o)) for o in yeni)
            oturum.commit()
            sonuc = tespit_et(oturum, kurallari_getir(oturum, self.kural_klasoru),
                              config.saat_dilimi())
            self.alarm_sayisi += sonuc.yeni
            alarmlari_yayinla(sonuc.yeni_alarmlar)
        socketio.emit("canli_durum", self.durum(), to=ODA)
        return len(yeni)

    # ------------------------------------------------------------ çalıştırma

    def baslat(self, seed: int | None = None) -> bool:
        with self._kilit:
            if self.calisiyor:
                return False
            self.calisiyor = True
            self._dur.clear()
        socketio.start_background_task(self._dongu, seed)
        return True

    def durdur(self) -> None:
        self._dur.set()

    def _dongu(self, seed: int | None) -> None:
        try:
            self.hazirla(seed)
            while not self._dur.is_set() and self._sira < len(self._olaylar):
                self.adim()
                socketio.sleep(ADIM_SN)
        finally:
            self.calisiyor = False
            socketio.emit("canli_durum", self.durum(), to=ODA)
