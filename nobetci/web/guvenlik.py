"""Panelin kendi güvenliği: şifre hash'leme, giriş hız sınırı, güvenlik başlıkları."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque

import bcrypt
from flask import Flask, request

SIFRE_MIN_UZUNLUK = 10


def sifre_hashle(sifre: str) -> str:
    return bcrypt.hashpw(sifre.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("ascii")


def sifre_dogrula(sifre: str, hash_: str) -> bool:
    try:
        return bcrypt.checkpw(sifre.encode("utf-8"), hash_.encode("ascii"))
    except ValueError:
        return False


# Kullanıcı yokken de aynı sürede cevap vermek için (kullanıcı adı tahmini zorlaşsın)
SAHTE_HASH = sifre_hashle("nobetci-sahte-sifre")


def sifre_kontrol(sifre: str) -> str | None:
    """Şifre politikası. Sorun varsa açıklama döner."""
    if len(sifre) < SIFRE_MIN_UZUNLUK:
        return f"şifre en az {SIFRE_MIN_UZUNLUK} karakter olmalı"
    if sifre.isdigit() or sifre.isalpha():
        return "şifre hem harf hem rakam/sembol içermeli"
    return None


class HizSiniri:
    """Basit, bellek içi kayan pencere hız sınırlayıcı (tek süreçli yerel kurulum için).

    Panel, kendi tespit ettiği brute-force saldırısına açık olmamalı: aynı IP + kullanıcı adı
    için belirli sürede en fazla N başarısız giriş denemesine izin verilir.
    """

    def __init__(self, limit: int = 5, pencere_sn: int = 300):
        self.limit = limit
        self.pencere_sn = pencere_sn
        self._kayit: dict[str, deque[float]] = defaultdict(deque)
        self._kilit = threading.Lock()

    def _temizle(self, anahtar: str, simdi: float) -> deque[float]:
        q = self._kayit[anahtar]
        while q and simdi - q[0] > self.pencere_sn:
            q.popleft()
        return q

    def engelli_mi(self, anahtar: str) -> int:
        """Engelliyse kaç saniye beklenmesi gerektiğini, değilse 0 döner."""
        with self._kilit:
            simdi = time.monotonic()
            q = self._temizle(anahtar, simdi)
            if len(q) >= self.limit:
                return int(self.pencere_sn - (simdi - q[0])) + 1
            return 0

    def basarisiz(self, anahtar: str) -> None:
        with self._kilit:
            self._kayit[anahtar].append(time.monotonic())

    def sifirla(self, anahtar: str) -> None:
        with self._kilit:
            self._kayit.pop(anahtar, None)


def guvenlik_basliklari(app: Flask) -> None:
    """Her yanıta güvenlik başlıkları ekler.

    CSP: Sadece kendi sunucumuzdan script/stil yüklenir, satır içi (inline) script yoktur.
    Bir log satırındaki XSS yükü arayüze bir şekilde sızsa bile tarayıcı onu çalıştırmaz.
    Harita döşemeleri için yalnızca OpenStreetMap görsellerine izin verilir.
    """

    @app.after_request
    def _ekle(yanit):
        host = request.host
        yanit.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data: https://tile.openstreetmap.org; "
            f"connect-src 'self' ws://{host} wss://{host}; "
            "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        )
        yanit.headers["X-Content-Type-Options"] = "nosniff"
        yanit.headers["X-Frame-Options"] = "DENY"
        yanit.headers["Referrer-Policy"] = "no-referrer"
        if request.path.startswith("/api/"):
            yanit.headers["Cache-Control"] = "no-store"
        return yanit
