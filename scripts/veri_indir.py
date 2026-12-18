"""Gerçek (etiketsiz) açık log veri setlerini indirir.

Veri setleri repoya kopyalanmaz; lisansları kaynak sayfalarından kontrol edilmelidir.

Kullanım:
    python scripts/veri_indir.py
    python -m nobetci --db gercek.db yukle data/gercek/OpenSSH_2k.log
    python -m nobetci --db gercek.db tespit
    python -m nobetci --db gercek.db ornekle --adet 20
"""

from __future__ import annotations

import sys
import urllib.request
from pathlib import Path

HEDEF = Path(__file__).resolve().parent.parent / "data" / "gercek"

VERI_SETLERI = [
    {
        "ad": "Loghub OpenSSH (2.000 satırlık örnek)",
        "url": "https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log",
        "dosya": "OpenSSH_2k.log",
        "lisans": "https://github.com/logpai/loghub (araştırma amaçlı kullanım; README'ye bakın)",
    },
]

ELLE_INDIRILECEKLER = [
    ("SecRepo web erişim logları", "https://www.secrepo.com/"),
]


def indir(url: str, hedef: Path) -> int:
    istek = urllib.request.Request(url, headers={"User-Agent": "nobetci-veri-indirici"})
    with urllib.request.urlopen(istek, timeout=60) as yanit:
        veri = yanit.read()
    hedef.write_bytes(veri)
    return len(veri)


def main() -> int:
    HEDEF.mkdir(parents=True, exist_ok=True)
    for v in VERI_SETLERI:
        yol = HEDEF / v["dosya"]
        if yol.exists():
            print(f"[var] {yol}")
            continue
        print(f"[indiriliyor] {v['ad']}")
        try:
            boyut = indir(v["url"], yol)
        except OSError as e:
            print(f"  Hata: {e}")
            return 1
        print(f"  -> {yol} ({boyut:,} bayt)")
        print(f"  Lisans: {v['lisans']}")
    print("\nAşağıdaki veri setleri lisans/erişim koşulları nedeniyle elle indirilmelidir:")
    for ad, url in ELLE_INDIRILECEKLER:
        print(f"  - {ad}: {url}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
