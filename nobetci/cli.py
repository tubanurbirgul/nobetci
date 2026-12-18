"""Komut satırı arayüzü:  python -m nobetci <komut>"""

from __future__ import annotations

import argparse
import sys
from datetime import UTC, date, datetime
from pathlib import Path

from sqlalchemy import func, select

from . import config
from .engine import ONEMLER, KuralHatasi
from .evaluate import (
    etiketleri_oku,
    markdown_tablo,
    ornek_olc,
    ornekle,
    simulasyon_olc,
    toplam,
)
from .models import Alert, LogSource, motoru_kapat, oturum_ac
from .parsers import SatirHatasi
from .services import kurallari_getir, log_yukle, tespit_et
from .simulator import simule_et

DEMO_DB = "nobetci_demo.db"


def veritabani_sil(db: str) -> None:
    motoru_kapat(db)
    for ek in ("", "-wal", "-shm"):
        Path(db + ek).unlink(missing_ok=True)


# ---------------------------------------------------------------- çıktı yardımcıları

def tablo(basliklar: list[str], satirlar: list[list], genislik: int = 70) -> str:
    hucreler = [[str(h) for h in basliklar]] + [
        [("" if h is None else str(h)) for h in s] for s in satirlar]
    hucreler = [[h if len(h) <= genislik else h[: genislik - 3] + "..." for h in s]
                for s in hucreler]
    gen = [max(len(s[i]) for s in hucreler) for i in range(len(basliklar))]
    cizgi = "+" + "+".join("-" * (g + 2) for g in gen) + "+"
    cikti = [cizgi]
    for no, s in enumerate(hucreler):
        cikti.append("| " + " | ".join(h.ljust(g) for h, g in zip(s, gen, strict=True)) + " |")
        if no == 0:
            cikti.append(cizgi)
    cikti.append(cizgi)
    return "\n".join(cikti)


def yerel(ts: datetime) -> str:
    return ts.replace(tzinfo=UTC).astimezone(config.saat_dilimi()).strftime("%Y-%m-%d %H:%M:%S")


def baslik(metin: str) -> None:
    print(f"\n=== {metin} ===")


# ---------------------------------------------------------------- komutlar

def komut_simule(a) -> int:
    etiket = simule_et(Path(a.cikti), seed=a.seed, tarih=date.fromisoformat(a.tarih),
                       tz=config.saat_dilimi())
    print(f"Simülasyon verisi üretildi: {a.cikti}/ (seed={a.seed}, tarih={a.tarih})")
    for dosya in etiket["meta"]["dosyalar"]:
        print(f"  - {dosya}")
    saldiri = sum(1 for s in etiket["senaryolar"] if s["tur"] == "saldiri")
    yaniltici = len(etiket["senaryolar"]) - saldiri
    print(f"  - etiketler.json ({saldiri} saldırı, {yaniltici} yanıltıcı senaryo)")
    return 0


def komut_yukle(a) -> int:
    referans = None
    if a.referans_tarih:
        referans = datetime.fromisoformat(a.referans_tarih)
    with oturum_ac(a.db) as oturum:
        for yol in map(Path, a.dosyalar):
            if not yol.is_file():
                print(f"Hata: dosya bulunamadı: {yol}")
                return 1
            try:
                s = log_yukle(oturum, yol, config.saat_dilimi(), a.tur, referans)
            except (ValueError, SatirHatasi) as e:
                print(f"Hata: {yol.name}: {e}")
                return 1
            if s.zaten_yuklu:
                print(f"{yol.name}: bu dosya zaten yüklü, atlandı (olaylar çoğaltılmadı)")
                continue
            o = s.okuma
            print(f"{yol.name} [{s.kaynak.log_type}]: {len(o.olaylar)} olay, "
                  f"{o.ilgisiz} ilgisiz satır, {o.hatali} satır okunamadı")
            for no, metin in o.hatali_ornekler:
                print(f"    okunamayan satır {no}: {metin}")
    return 0


def _kurallar(oturum):
    return kurallari_getir(oturum, config.kural_klasoru())


def komut_tespit(a) -> int:
    with oturum_ac(a.db) as oturum:
        kurallar = _kurallar(oturum)
        s = tespit_et(oturum, kurallar, config.saat_dilimi())
    print(f"{len(kurallar)} kural çalıştı: {s.yeni} yeni alarm, {s.guncellenen} alarm "
          f"güncellendi, {s.degismeyen} alarm değişmedi")
    return 0


def komut_alarmlar(a) -> int:
    with oturum_ac(a.db) as oturum:
        if a.detay is not None:
            alarm = oturum.get(Alert, a.detay)
            if alarm is None:
                print(f"Hata: {a.detay} numaralı alarm yok")
                return 1
            print(f"Alarm #{alarm.id}  [{alarm.severity.upper()}]  {alarm.rule_name}")
            print(f"  MITRE     : {alarm.mitre}")
            print(f"  Özet      : {alarm.summary}")
            print(f"  Zaman     : {yerel(alarm.first_seen)}  ->  {yerel(alarm.last_seen)}")
            print(f"  Durum     : {alarm.status}")
            print(f"  Kanıt ({alarm.event_count} satır):")
            for e in alarm.events[: a.limit]:
                print(f"    {e.source.name}:{e.line_no}  {e.raw}")
            if alarm.event_count > a.limit:
                print(f"    ... ve {alarm.event_count - a.limit} satır daha")
            return 0

        sorgu = select(Alert)
        if a.kural:
            sorgu = sorgu.where(Alert.rule_id == a.kural)
        alarmlar = list(oturum.scalars(sorgu))
        if a.onem:
            alarmlar = [x for x in alarmlar if ONEMLER[x.severity] >= ONEMLER[a.onem]]
        alarmlar.sort(key=lambda x: (-ONEMLER[x.severity], x.first_seen))
        satirlar = [[x.id, x.severity.upper(), x.rule_id, yerel(x.first_seen)[11:], x.event_count,
                     x.summary] for x in alarmlar[: a.limit]]
        print(tablo(["#", "Önem", "Kural", "Saat", "Olay", "Özet"], satirlar))
        print(f"Toplam {len(alarmlar)} alarm. Ayrıntı için: python -m nobetci alarmlar --detay <#>")
    return 0


def komut_olc(a) -> int:
    if a.ornek:
        sonuclar = ornek_olc(Path(a.ornek))
        if not sonuclar:
            print("Örnek dosyasında 'karar' sütunu D/Y ile işaretlenmiş satır yok.")
            return 1
        satirlar = [[k, d, y, "-" if p is None else f"{p:.2f}"] for k, d, y, p in sonuclar]
        print(tablo(["Kural", "Doğru (D)", "Yanlış (Y)", "Tahmini precision"], satirlar))
        return 0

    etiket_yolu = Path(a.etiketler)
    if not etiket_yolu.is_file():
        print(f"Hata: cevap anahtarı bulunamadı: {etiket_yolu} (önce 'simule' çalıştırın)")
        return 1
    with oturum_ac(a.db) as oturum:
        olcumler = simulasyon_olc(oturum, etiketleri_oku(etiket_yolu), _kurallar(oturum))

    def f(x):
        return "-" if x is None else f"{x:.2f}"

    satirlar = [[o.kural_id, o.alarm, o.dogru, o.yanlis, f(o.precision), f(o.recall)]
                for o in olcumler]
    t = toplam(olcumler)
    satirlar.append(["TOPLAM", t.alarm, t.dogru, t.yanlis, f(t.precision), f(t.recall)])
    print(tablo(["Kural", "Alarm", "Doğru", "Yanlış", "Precision", "Recall"], satirlar))

    notlar = [(o.kural_id, "kaçırıldı", k) for o in olcumler for k in o.kacirilanlar]
    notlar += [(o.kural_id, "yanlış alarm", y) for o in olcumler for y in o.yanlis_alarmlar]
    if notlar:
        print("\nBilinen zayıflıklar (beklenen):")
        for kural_id, tur, metin in notlar:
            print(f"  - {kural_id}: {tur} -> {metin}")
    if a.markdown:
        Path(a.markdown).parent.mkdir(parents=True, exist_ok=True)
        Path(a.markdown).write_text(markdown_tablo(olcumler), encoding="utf-8")
        print(f"\nMarkdown tablosu yazıldı: {a.markdown}")
    return _esik_kontrol(t, getattr(a, "min_precision", None), getattr(a, "min_recall", None))


def _esik_kontrol(t, min_p: float | None, min_r: float | None) -> int:
    """CI için: ölçüm belirlenen eşiğin altına düşerse hata kodu döndür."""
    sorunlar = []
    if min_p is not None and (t.precision or 0) < min_p:
        sorunlar.append(f"precision {t.precision:.2f} < {min_p:.2f}")
    if min_r is not None and (t.recall or 0) < min_r:
        sorunlar.append(f"recall {t.recall:.2f} < {min_r:.2f}")
    if sorunlar:
        print("\nÖLÇÜM EŞİĞİN ALTINDA: " + ", ".join(sorunlar))
        return 1
    if min_p is not None or min_r is not None:
        print("\nÖlçüm eşiği geçti.")
    return 0


# ---------------------------------------------------------------- yapay zekâ (Paket 3)

def komut_acikla(a) -> int:
    from .ai import LimitAsildi, SaglayiciHatasi, alarm_acikla, saglayici_sec

    with oturum_ac(a.db) as oturum:
        alarm = oturum.get(Alert, a.alarm_id)
        if alarm is None:
            print(f"Alarm bulunamadı: {a.alarm_id}")
            return 1
        kural = next((k for k in kurallari_getir(oturum, config.kural_klasoru(), False)
                      if k.id == alarm.rule_id), None)
        try:
            s = saglayici_sec(a.saglayici)
            sonuc = alarm_acikla(oturum, alarm, s, config.saat_dilimi(),
                                 kural.aciklama.strip() if kural else None, "cli",
                                 yenile=a.yenile)
        except (LimitAsildi, SaglayiciHatasi) as e:
            print(f"Hata: {e}")
            return 1
        oturum.commit()
    kaynak = "önbellek" if sonuc.onbellekten else "yeni üretildi"
    print(f"Alarm #{alarm.id} · {sonuc.saglayici} ({sonuc.model}) · {kaynak}\n")
    print(sonuc.metin)
    print("\nKaynaklar: " + ", ".join(f"{k['id']} {k['ad']}" for k in sonuc.kaynaklar))
    if sonuc.dogrulanmamis:
        print("UYARI: bilgi tabanında olmayan teknik numaraları: "
              + ", ".join(sonuc.dogrulanmamis))
    if a.istemi_goster:
        print("\n===== Modele gönderilen (maskeli) veri =====\n" + sonuc.gonderilen)
    return 0


def komut_ai_olc(a) -> int:
    """RAG ölçümü: (1) MITRE numarası verilmeden arama doğru tekniği buluyor mu,
    (2) veritabanındaki tüm alarmlarda maskeleme sonrası gerçek değer kalıyor mu."""
    from .ai import bilgi_tabani, istek_olustur, maskeleyici_olustur

    bt = bilgi_tabani()
    with oturum_ac(a.db) as oturum:
        kurallar = kurallari_getir(oturum, config.kural_klasoru(), sadece_aktif=False)
        satirlar, ilk1, ilk3 = [], 0, 0
        for k in kurallar:
            bulunan = [t.id for t, _ in bt.puanla(f"{k.ad} {k.aciklama}")[:3]]
            ilk1 += bulunan[:1] == [k.mitre]
            ilk3 += k.mitre in bulunan
            satirlar.append([k.id, k.mitre, ", ".join(bulunan),
                             "1." if bulunan[:1] == [k.mitre] else
                             ("ilk 3" if k.mitre in bulunan else "YOK")])
        print("1) Arama isabeti (MITRE numarası verilmeden, sadece kural adı ve açıklaması)")
        print(tablo(["Kural", "Beklenen", "Bulunan (ilk 3)", "Sonuç"], satirlar))
        n = max(1, len(kurallar))
        isabet3 = ilk3 / n
        print(f"İsabet@1: {ilk1}/{n} ({ilk1 / n:.2f})   İsabet@3: {ilk3}/{n} ({isabet3:.2f})")

        alarmlar = list(oturum.scalars(select(Alert)))
        maskelenen, sizinti = 0, 0
        for alarm in alarmlar:
            m = maskeleyici_olustur(alarm)
            istek = istek_olustur(alarm, m, config.saat_dilimi(), None, bt)
            sizinti += len(m.sizinti("\n".join(istek.kanit + [str(v) for v in
                                                               istek.alarm.values()])))
            maskelenen += len(m.tablo)
    print(f"\n2) Maskeleme: {len(alarmlar)} alarm, {maskelenen} farklı değer maskelendi, "
          f"{sizinti} sızıntı")
    if isabet3 < a.esik or sizinti:
        print(f"\nAI ÖLÇÜMÜ BAŞARISIZ (eşik isabet@3 >= {a.esik}, sızıntı = 0)")
        return 1
    print("\nAI ölçümü geçti.")
    return 0


def komut_ornekle(a) -> int:
    haric = set()
    if a.haric_etiketler and Path(a.haric_etiketler).is_file():
        haric = set(etiketleri_oku(Path(a.haric_etiketler))["meta"].get("sha256", {}).values())
    with oturum_ac(a.db) as oturum:
        n = ornekle(oturum, Path(a.cikti), a.adet, haric_hashler=haric)
    print(f"{n} alarm {a.cikti} dosyasına yazıldı.")
    print("Her satırın 'karar' sütununa D (doğru) veya Y (yanlış) yazın, sonra:")
    print(f"  python -m nobetci olc --ornek {a.cikti}")
    return 0


def komut_demo(a) -> int:
    db = a.db
    if db == DEMO_DB:
        veritabani_sil(db)
    klasor = Path(a.klasor)

    baslik("1/5 Simülasyon verisi üretiliyor")
    komut_simule(argparse.Namespace(cikti=str(klasor), seed=a.seed, tarih="2026-12-16"))

    baslik("2/5 Loglar okunuyor")
    etiket = etiketleri_oku(klasor / "etiketler.json")
    yukle = argparse.Namespace(
        db=db, tur=None, referans_tarih=etiket["meta"]["referans_tarih"],
        dosyalar=[str(klasor / d) for d in etiket["meta"]["dosyalar"]])
    if komut_yukle(yukle):
        return 1

    baslik("3/5 Kurallar çalıştırılıyor")
    komut_tespit(argparse.Namespace(db=db))

    baslik("4/5 Alarmlar")
    komut_alarmlar(argparse.Namespace(db=db, detay=None, kural=None, onem=None, limit=50))

    baslik("5/5 Doğruluk ölçümü (simülasyon)")
    komut_olc(argparse.Namespace(db=db, ornek=None, etiketler=str(klasor / "etiketler.json"),
                                 markdown=a.markdown))
    with oturum_ac(db) as oturum:
        olay = oturum.scalar(select(func.sum(LogSource.parsed_lines)))
    print(f"\nDemo tamamlandı. Veritabanı: {db} ({olay} olay)")
    return 0


def komut_kullanici_ekle(a) -> int:
    import getpass

    from sqlalchemy import func as sfunc

    from .models import ROLLER, User
    from .services import denetim_yaz
    from .web.guvenlik import sifre_hashle, sifre_kontrol

    if a.rol not in ROLLER:
        print(f"Hata: rol şunlardan biri olmalı: {', '.join(ROLLER)}")
        return 1
    sifre = getpass.getpass("Şifre: ")
    if sorun := sifre_kontrol(sifre):
        print(f"Hata: {sorun}")
        return 1
    if getpass.getpass("Şifre (tekrar): ") != sifre:
        print("Hata: şifreler eşleşmiyor")
        return 1
    with oturum_ac(a.db) as oturum:
        if oturum.scalar(select(User).where(sfunc.lower(User.username) == a.kullanici.lower())):
            print(f"Hata: '{a.kullanici}' zaten var")
            return 1
        oturum.add(User(username=a.kullanici, password_hash=sifre_hashle(sifre), role=a.rol))
        denetim_yaz(oturum, None, "kullanici_ekle", a.kullanici, f"rol={a.rol} (komut satırı)")
        oturum.commit()
    print(f"'{a.kullanici}' ({a.rol}) oluşturuldu.")
    return 0


def demo_kullanicilari(db: str) -> list[tuple[str, str, str]]:
    """Demo veritabanında admin/analist/izleyici hesaplarını rastgele şifrelerle hazırlar.

    Şifreler koda gömülü değildir; her panel --demo başlatmasında yeniden üretilip
    sadece terminale yazılır.
    """
    import secrets

    from .models import User
    from .web.guvenlik import sifre_hashle

    hesaplar = []
    with oturum_ac(db) as oturum:
        for ad, rol in (("admin", "admin"), ("analist", "analist"), ("izleyici", "izleyici")):
            sifre = secrets.token_urlsafe(9) + "7"
            k = oturum.scalar(select(User).where(User.username == ad))
            if k is None:
                k = User(username=ad, role=rol)
                oturum.add(k)
            k.password_hash, k.role, k.active = sifre_hashle(sifre), rol, True
            hesaplar.append((ad, rol, sifre))
        oturum.commit()
    return hesaplar


def komut_panel(a) -> int:
    import contextlib
    import io

    from .web import create_app, socketio

    if a.demo:
        if a.sifirla or not Path(a.db).exists():
            print("Demo verisi hazırlanıyor...")
            with contextlib.redirect_stdout(io.StringIO()):
                komut_demo(argparse.Namespace(db=a.db, klasor="ornek_veri", seed=42,
                                              markdown=None))
        hesaplar = demo_kullanicilari(a.db)
        print("\nDemo hesapları (şifreler her başlatmada yeniden üretilir):")
        for ad, rol, sifre in hesaplar:
            print(f"  {ad:<9} ({rol:<8})  şifre: {sifre}")
    else:
        from .models import User
        with oturum_ac(a.db) as oturum:
            if oturum.scalar(select(func.count()).select_from(User)) == 0:
                print("Henüz kullanıcı yok. Önce bir admin oluşturun:")
                print("  python -m nobetci kullanici-ekle --kullanici admin --rol admin")
                return 1

    if a.host not in ("127.0.0.1", "localhost"):
        print(f"UYARI: Panel {a.host} adresinde dinliyor; ağdaki diğer cihazlar erişebilir.")
    app = create_app(a.db, canli_hiz=a.hiz)
    if a.canli:
        with app.app_context():
            app.extensions["nobetci_canli"].baslat()
        print("Canlı akış başlatıldı.")
    print(f"\nPanel: http://{a.host}:{a.port}   (durdurmak için Ctrl+C)")
    # Yerel geliştirme sunucusu. İnternete açık kurulum için gunicorn/eventlet + HTTPS gerekir.
    socketio.run(app, host=a.host, port=a.port, allow_unsafe_werkzeug=True)
    return 0


# ---------------------------------------------------------------- argümanlar

def parser_olustur() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="nobetci", description="Nöbetçi - mini SIEM")
    p.add_argument("--db", help=f"veritabanı dosyası (varsayılan: {config.VARSAYILAN_DB})")
    alt = p.add_subparsers(dest="komut", required=True, metavar="komut")

    s = alt.add_parser("simule", help="etiketli örnek loglar üret")
    s.add_argument("--cikti", default="ornek_veri")
    s.add_argument("--seed", type=int, default=42)
    s.add_argument("--tarih", default="2026-12-16", help="simüle edilen gün (YYYY-AA-GG)")
    s.set_defaults(func=komut_simule)

    s = alt.add_parser("yukle", help="log dosyalarını oku ve veritabanına yaz")
    s.add_argument("dosyalar", nargs="+")
    s.add_argument("--tur", choices=["ssh", "apache", "windows"], help="otomatik tanıma yerine")
    s.add_argument("--referans-tarih", dest="referans_tarih",
                   help="yılsız loglar için referans tarih (varsayılan: dosya tarihi)")
    s.set_defaults(func=komut_yukle)

    s = alt.add_parser("tespit", help="kuralları çalıştır, alarm üret")
    s.set_defaults(func=komut_tespit)

    s = alt.add_parser("alarmlar", help="alarmları listele")
    s.add_argument("--onem", choices=list(ONEMLER), help="en az bu önemdekiler")
    s.add_argument("--kural", help="sadece bu kuralın alarmları")
    s.add_argument("--limit", type=int, default=50)
    s.add_argument("--detay", type=int, help="bir alarmın kanıt satırlarını göster")
    s.set_defaults(func=komut_alarmlar)

    s = alt.add_parser("olc", help="precision/recall ölçümü")
    s.add_argument("--etiketler", default="ornek_veri/etiketler.json")
    s.add_argument("--markdown", help="README için Markdown tablosu yaz")
    s.add_argument("--ornek", help="elle işaretlenmiş örnek CSV'sinden tahmini precision")
    s.add_argument("--min-precision", dest="min_precision", type=float,
                   help="CI: toplam precision bu değerin altındaysa hata ver")
    s.add_argument("--min-recall", dest="min_recall", type=float,
                   help="CI: toplam recall bu değerin altındaysa hata ver")
    s.set_defaults(func=komut_olc)

    s = alt.add_parser("ornekle", help="gerçek veri alarmlarından elle inceleme örneği çıkar")
    s.add_argument("--adet", type=int, default=20)
    s.add_argument("--cikti", default="ornekler.csv")
    s.add_argument("--haric-etiketler", dest="haric_etiketler",
                   default="ornek_veri/etiketler.json",
                   help="bu cevap anahtarındaki simülasyon dosyalarını hariç tut")
    s.set_defaults(func=komut_ornekle)

    s = alt.add_parser("kullanici-ekle", help="panel kullanıcısı oluştur (şifre sorulur)")
    s.add_argument("--kullanici", required=True)
    s.add_argument("--rol", default="analist", help="izleyici, analist veya admin")
    s.set_defaults(func=komut_kullanici_ekle)

    s = alt.add_parser("panel", help="web panelini başlat")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=5000)
    s.add_argument("--demo", action="store_true",
                   help="demo veritabanı ve rastgele şifreli demo hesaplarıyla başlat")
    s.add_argument("--sifirla", action="store_true", help="--demo ile: demo verisini yeniden üret")
    s.add_argument("--canli", action="store_true", help="canlı akışı hemen başlat")
    s.add_argument("--hiz", type=int, default=300, help="canlı akış hız çarpanı")
    s.set_defaults(func=komut_panel)

    s = alt.add_parser("acikla", help="bir alarmı yapay zekâ ile açıkla (RAG)")
    s.add_argument("alarm_id", type=int)
    s.add_argument("--saglayici", choices=["yerel", "ollama", "gemini"],
                   help="varsayılan: NOBETCI_AI_SAGLAYICI veya yerel")
    s.add_argument("--yenile", action="store_true", help="önbelleği kullanma")
    s.add_argument("--istemi-goster", dest="istemi_goster", action="store_true",
                   help="modele gönderilen maskeli veriyi de yazdır")
    s.set_defaults(func=komut_acikla)

    s = alt.add_parser("ai-olc", help="RAG arama isabeti ve maskeleme sızıntı ölçümü")
    s.add_argument("--esik", type=float, default=0.9, help="en düşük isabet@3 (varsayılan 0.9)")
    s.set_defaults(func=komut_ai_olc)

    s = alt.add_parser("demo", help="simüle et, yükle, tespit et, ölç (hepsi sırayla)")
    s.add_argument("--klasor", default="ornek_veri")
    s.add_argument("--seed", type=int, default=42)
    s.add_argument("--markdown", help="ölçüm tablosunu Markdown olarak da yaz")
    s.set_defaults(func=komut_demo)
    return p


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    a = parser_olustur().parse_args(argv)
    if a.db is None:
        demo = a.komut == "demo" or (a.komut == "panel" and a.demo)
        a.db = DEMO_DB if demo else config.db_yolu()
    try:
        return a.func(a)
    except KuralHatasi as e:
        print(f"Kural hatası: {e}")
        return 1
