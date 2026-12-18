"""Okuyucu kayıt defteri (eklenti yapısı)."""

from __future__ import annotations

from .base import LogOkuyucu

OKUYUCULAR: dict[str, LogOkuyucu] = {}


def kaydet(sinif: type[LogOkuyucu]) -> type[LogOkuyucu]:
    OKUYUCULAR[sinif.ad] = sinif()
    return sinif
