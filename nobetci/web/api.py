"""Panelin REST uç noktaları."""

from __future__ import annotations

import ipaddress
import re
import tempfile
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path

from flask import Blueprint, current_app, g, jsonify, request
from flask_jwt_extended import current_user
from sqlalchemy import func, select
from werkzeug.utils import secure_filename

from .. import config
from ..ai import (
    LimitAsildi,
    SaglayiciHatasi,
    alarm_acikla,
    gunluk_kullanim,
    gunluk_limit,
    saglayici_sec,
    son_aciklama,
)
from ..engine import ONEMLER, KuralHatasi
from ..geo import konum_bul
from ..models import (
    ALARM_DURUMLARI,
    ROLLER,
    Alert,
    AlertNote,
    AuditLog,
    Event,
    LogSource,
    RuleOverride,
    User,
)
from ..parsers import SatirHatasi
from ..services import denetim_yaz, kurallari_getir, log_yukle, tespit_et
from .auth import hata, istemci_ip, kullanici_sozluk, rol_gerekli
from .guvenlik import sifre_hashle, sifre_kontrol
from .serialize import alarm_sozluk, denetim_sozluk, not_sozluk, olay_sozluk, zaman
from .soket import alarmlari_yayinla

bp = Blueprint("api", __name__, url_prefix="/api")

IZINLI_UZANTILAR = {".log", ".txt", ".csv"}
KULLANICI_ADI = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")


# ---------------------------------------------------------------- yardımcılar

def _tz():
    return config.saat_dilimi()


def _sayfa():
    try:
        sayfa = max(1, int(request.args.get("sayfa", 1)))
        boyut = min(200, max(1, int(request.args.get("boyut", 50))))
    except ValueError:
        sayfa, boyut = 1, 50
    return sayfa, boyut


def _sayfali(sorgu, donustur):
    sayfa, boyut = _sayfa()
    toplam = g.oturum.scalar(select(func.count()).select_from(sorgu.subquery()))
    kayitlar = g.oturum.scalars(sorgu.offset((sayfa - 1) * boyut).limit(boyut))
    return jsonify({"kayitlar": [donustur(k) for k in kayitlar], "toplam": toplam,
                    "sayfa": sayfa, "boyut": boyut})


def _zaman_parametresi(ad: str) -> datetime | None:
    deger = request.args.get(ad)
    if not deger:
        return None
    try:
        dt = datetime.fromisoformat(deger.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.astimezone(UTC).replace(tzinfo=None) if dt.tzinfo else dt


def _kurallar():
    return kurallari_getir(g.oturum, current_app.config["NOBETCI_KURALLAR"])


def tespit_calistir() -> int:
    """Tespit motorunu çalıştırır, yeni alarmları canlı yayınlar."""
    sonuc = tespit_et(g.oturum, _kurallar(), _tz())
    alarmlari_yayinla(sonuc.yeni_alarmlar)
    return sonuc.yeni


# ---------------------------------------------------------------- genel bakış

@bp.get("/ozet")
@rol_gerekli("izleyici")
def ozet():
    son = g.oturum.scalar(select(func.max(Event.timestamp)))
    if son is None:
        return jsonify({"bos": True})
    bas = son - timedelta(hours=24)
    olaylar = g.oturum.execute(
        select(Event.timestamp, Event.log_type).where(Event.timestamp > bas)).all()
    alarmlar = list(g.oturum.scalars(select(Alert).where(Alert.last_seen > bas)))

    tz = _tz()

    def saat(ts):
        return ts.replace(tzinfo=UTC).astimezone(tz).strftime("%d.%m %H:00")

    saatler = [saat(bas + timedelta(hours=i + 1)) for i in range(24)]
    olay_saat, alarm_saat = Counter(saat(t) for t, _ in olaylar), Counter(
        saat(a.first_seen) for a in alarmlar)

    ip_alarm: dict[str, list] = defaultdict(list)
    for a in alarmlar:
        if a.src_ip:
            ip_alarm[a.src_ip].append(a)
    en_cok = sorted(ip_alarm.items(), key=lambda x: (-len(x[1]),
                    -max(ONEMLER[a.severity] for a in x[1])))[:5]
    return jsonify({
        "bos": False,
        "pencere": {"baslangic": zaman(bas), "bitis": zaman(son)},
        "olay_sayisi": len(olaylar),
        "log_turleri": dict(Counter(t for _, t in olaylar)),
        "alarm_sayisi": len(alarmlar),
        "acik_alarm": sum(1 for a in alarmlar if a.status in ("acik", "inceleniyor")),
        "onem_dagilimi": {o: sum(1 for a in alarmlar if a.severity == o) for o in ONEMLER},
        "saatlik": [{"saat": s, "olay": olay_saat.get(s, 0), "alarm": alarm_saat.get(s, 0)}
                    for s in saatler],
        "en_cok_saldiran": [{"ip": ip, "alarm": len(liste),
                             "en_yuksek_onem": max(liste, key=lambda a: ONEMLER[a.severity]
                                                   ).severity,
                             "konum": konum_bul(ip).sozluk()} for ip, liste in en_cok],
        "son_alarmlar": [alarm_sozluk(a) for a in sorted(
            alarmlar, key=lambda a: a.first_seen, reverse=True)[:8]],
    })


# ---------------------------------------------------------------- olaylar

@bp.get("/olaylar")
@rol_gerekli("izleyici")
def olaylar():
    s = select(Event)
    if ip := request.args.get("ip"):
        s = s.where(Event.src_ip == ip)
    if lt := request.args.get("log_type"):
        s = s.where(Event.log_type == lt)
    if et := request.args.get("event_type"):
        s = s.where(Event.event_type == et)
    if kul := request.args.get("user"):
        s = s.where(Event.user == kul)
    if q := request.args.get("q"):
        s = s.where(Event.raw.contains(q, autoescape=True))
    if bas := _zaman_parametresi("baslangic"):
        s = s.where(Event.timestamp >= bas)
    if bit := _zaman_parametresi("bitis"):
        s = s.where(Event.timestamp <= bit)
    return _sayfali(s.order_by(Event.timestamp.desc(), Event.id.desc()), olay_sozluk)


# ---------------------------------------------------------------- alarmlar

@bp.get("/alarmlar")
@rol_gerekli("izleyici")
def alarmlar():
    s = select(Alert)
    if durum := request.args.get("durum"):
        s = s.where(Alert.status.in_(durum.split(",")))
    if onem := request.args.get("onem"):
        if onem in ONEMLER:
            s = s.where(Alert.severity.in_([o for o, d in ONEMLER.items()
                                             if d >= ONEMLER[onem]]))
    if kural := request.args.get("kural"):
        s = s.where(Alert.rule_id == kural)
    if ip := request.args.get("ip"):
        s = s.where(Alert.src_ip == ip)
    if q := request.args.get("q"):
        s = s.where(Alert.summary.contains(q, autoescape=True))
    return _sayfali(s.order_by(Alert.first_seen.desc(), Alert.id.desc()), alarm_sozluk)


@bp.get("/alarmlar/<int:alarm_id>")
@rol_gerekli("izleyici")
def alarm_detay(alarm_id: int):
    a = g.oturum.get(Alert, alarm_id)
    if a is None:
        return hata(404, "Alarm bulunamadı")
    veri = alarm_sozluk(a)
    veri["kanit"] = [olay_sozluk(e) for e in a.events[:500]]
    veri["notlar"] = [not_sozluk(n) for n in a.notes]
    veri["konum"] = konum_bul(a.src_ip).sozluk()
    veri["kural_aciklama"] = _kural_aciklama(a.rule_id)
    return jsonify(veri)


def _kural_aciklama(kural_id: str) -> str | None:
    kural = next((k for k in kurallari_getir(g.oturum, current_app.config["NOBETCI_KURALLAR"],
                                             sadece_aktif=False) if k.id == kural_id), None)
    return kural.aciklama.strip() if kural else None


@bp.patch("/alarmlar/<int:alarm_id>")
@rol_gerekli("analist")
def alarm_guncelle(alarm_id: int):
    a = g.oturum.get(Alert, alarm_id)
    if a is None:
        return hata(404, "Alarm bulunamadı")
    veri = request.get_json(silent=True) or {}
    degisiklikler = []
    if "durum" in veri:
        if veri["durum"] not in ALARM_DURUMLARI:
            return hata(400, f"Geçersiz durum (seçenekler: {', '.join(ALARM_DURUMLARI)})")
        if veri["durum"] != a.status:
            degisiklikler.append(f"durum: {a.status} -> {veri['durum']}")
            a.status = veri["durum"]
    if "atanan" in veri:
        if veri["atanan"] in (None, ""):
            yeni = None
        else:
            yeni = g.oturum.scalar(select(User).where(User.username == str(veri["atanan"])))
            if yeni is None or not yeni.active or ROLLER.index(yeni.role) < 1:
                return hata(400, "Alarm sadece aktif bir analist veya admine atanabilir")
        eski_ad = a.assignee.username if a.assignee else None
        yeni_ad = yeni.username if yeni else None
        if eski_ad != yeni_ad:
            degisiklikler.append(f"atanan: {eski_ad or '-'} -> {yeni_ad or '-'}")
            a.assignee = yeni
    if degisiklikler:
        denetim_yaz(g.oturum, current_user, "alarm_guncelle", f"alarm #{a.id}",
                    "; ".join(degisiklikler), istemci_ip())
    g.oturum.commit()
    return jsonify(alarm_sozluk(a))


@bp.post("/alarmlar/<int:alarm_id>/not")
@rol_gerekli("analist")
def not_ekle(alarm_id: int):
    a = g.oturum.get(Alert, alarm_id)
    if a is None:
        return hata(404, "Alarm bulunamadı")
    metin = str((request.get_json(silent=True) or {}).get("metin", "")).strip()
    if not 1 <= len(metin) <= 2000:
        return hata(400, "Not 1-2000 karakter olmalı")
    n = AlertNote(alert_id=a.id, user_id=current_user.id, text=metin)
    g.oturum.add(n)
    denetim_yaz(g.oturum, current_user, "not_ekle", f"alarm #{a.id}", None, istemci_ip())
    g.oturum.commit()
    return jsonify(not_sozluk(n)), 201


# ---------------------------------------------------------------- IP ve harita

@bp.get("/ip/<ip>")
@rol_gerekli("izleyici")
def ip_detay(ip: str):
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return hata(400, "Geçersiz IP adresi")
    toplam = g.oturum.scalar(select(func.count()).where(Event.src_ip == ip))
    ilk_son = g.oturum.execute(select(func.min(Event.timestamp), func.max(Event.timestamp))
                               .where(Event.src_ip == ip)).one()
    olaylar = g.oturum.scalars(select(Event).where(Event.src_ip == ip)
                               .order_by(Event.timestamp).limit(500))
    alarmlar = list(g.oturum.scalars(select(Alert).where(Alert.src_ip == ip)
                                     .order_by(Alert.first_seen)))
    return jsonify({
        "ip": ip, "konum": konum_bul(ip).sozluk(), "olay_sayisi": toplam,
        "ilk": zaman(ilk_son[0]), "son": zaman(ilk_son[1]),
        "olay_turleri": dict(Counter(t for (t,) in g.oturum.execute(
            select(Event.event_type).where(Event.src_ip == ip)))),
        "kurallar": dict(Counter(a.rule_id for a in alarmlar)),
        "alarmlar": [alarm_sozluk(a) for a in alarmlar],
        "olaylar": [olay_sozluk(e) for e in olaylar],
    })


@bp.get("/harita")
@rol_gerekli("izleyici")
def harita():
    gruplar: dict[str, list[Alert]] = defaultdict(list)
    for a in g.oturum.scalars(select(Alert).where(Alert.src_ip.is_not(None))):
        gruplar[a.src_ip].append(a)
    noktalar, konumsuz = [], 0
    for ip, liste in gruplar.items():
        k = konum_bul(ip)
        if k.enlem is None:
            konumsuz += 1
            continue
        noktalar.append({"ip": ip, "alarm": len(liste), "konum": k.sozluk(),
                         "en_yuksek_onem": max(liste, key=lambda a: ONEMLER[a.severity]).severity,
                         "kurallar": sorted({a.rule_id for a in liste})})
    return jsonify({"noktalar": noktalar, "konumsuz": konumsuz})


# ---------------------------------------------------------------- kurallar

@bp.get("/kurallar")
@rol_gerekli("izleyici")
def kurallar():
    sayilar = dict(g.oturum.execute(select(Alert.rule_id, func.count()).group_by(Alert.rule_id))
                   .all())
    ayarlar = {r.rule_id: r for r in g.oturum.scalars(select(RuleOverride))}
    sonuc = []
    for k in kurallari_getir(g.oturum, current_app.config["NOBETCI_KURALLAR"],
                             sadece_aktif=False):
        r = ayarlar.get(k.id)
        sonuc.append({
            "id": k.id, "ad": k.ad, "aciklama": k.aciklama.strip(), "tip": k.tip,
            "onem": k.onem, "mitre": k.mitre, "aktif": k.aktif, "dosya": k.dosya,
            "esik": k.esik if k.tip == "esik" else None,
            "pencere_sn": k.pencere_sn if k.tip in ("esik", "sirali") else None,
            "alarm_sayisi": sayilar.get(k.id, 0),
            "degistiren": r.updated_by if r else None,
            "degisiklik_zamani": zaman(r.updated_at) if r else None,
        })
    return jsonify(sonuc)


@bp.patch("/kurallar/<kural_id>")
@rol_gerekli("admin")
def kural_guncelle(kural_id: str):
    kurallar_ = {k.id: k for k in kurallari_getir(
        g.oturum, current_app.config["NOBETCI_KURALLAR"], sadece_aktif=False)}
    k = kurallar_.get(kural_id)
    if k is None:
        return hata(404, "Kural bulunamadı")
    veri = request.get_json(silent=True) or {}
    r = g.oturum.get(RuleOverride, kural_id) or RuleOverride(rule_id=kural_id)
    degisiklikler = []
    if "aktif" in veri:
        if not isinstance(veri["aktif"], bool):
            return hata(400, "'aktif' true/false olmalı")
        r.active = veri["aktif"]
        degisiklikler.append(f"aktif={veri['aktif']}")
    for alan, sutun, tipler, ust in (("esik", "threshold", ("esik",), 10000),
                                     ("pencere_sn", "window_sec", ("esik", "sirali"), 86400)):
        if alan in veri:
            deger = veri[alan]
            if k.tip not in tipler:
                return hata(400, f"'{alan}' bu kural tipinde ({k.tip}) değiştirilemez")
            if not isinstance(deger, int) or isinstance(deger, bool) or not 1 <= deger <= ust:
                return hata(400, f"'{alan}' 1-{ust} arası bir tam sayı olmalı")
            setattr(r, sutun, deger)
            degisiklikler.append(f"{alan}={deger}")
    if not degisiklikler:
        return hata(400, "Değiştirilecek alan yok (aktif, esik, pencere_sn)")
    r.updated_by = current_user.username
    g.oturum.add(r)
    denetim_yaz(g.oturum, current_user, "kural_guncelle", kural_id, ", ".join(degisiklikler),
                istemci_ip())
    g.oturum.commit()
    return jsonify({"tamam": True, "degisiklik": degisiklikler})


@bp.post("/tespit")
@rol_gerekli("analist")
def tespit():
    try:
        yeni = tespit_calistir()
    except KuralHatasi as e:
        return hata(500, f"Kural hatası: {e}")
    denetim_yaz(g.oturum, current_user, "tespit_calistir", None, f"{yeni} yeni alarm",
                istemci_ip())
    g.oturum.commit()
    return jsonify({"yeni_alarm": yeni})


# ---------------------------------------------------------------- log yükleme

@bp.post("/yukle")
@rol_gerekli("analist")
def yukle():
    dosya = request.files.get("dosya")
    if dosya is None or not dosya.filename:
        return hata(400, "Dosya seçilmedi")
    ad = secure_filename(dosya.filename) or "yuklenen.log"
    if Path(ad).suffix.lower() not in IZINLI_UZANTILAR:
        return hata(400, f"İzin verilen uzantılar: {', '.join(sorted(IZINLI_UZANTILAR))}")
    tur = request.form.get("tur") or None
    if tur not in (None, "ssh", "apache", "windows"):
        return hata(400, "Geçersiz log türü")

    # Dosya rastgele adlı geçici bir konuma yazılır, okunur ve silinir; asla çalıştırılmaz.
    with tempfile.TemporaryDirectory(prefix="nobetci_") as klasor:
        gecici = Path(klasor) / "yukleme.dat"
        dosya.save(gecici)
        try:
            sonuc = log_yukle(g.oturum, gecici, _tz(), tur, ad=ad)
        except (ValueError, SatirHatasi) as e:
            g.oturum.rollback()
            return hata(400, f"Dosya okunamadı: {e}")
    if sonuc.zaten_yuklu:
        return hata(409, "Bu dosya daha önce yüklenmiş")
    yeni = tespit_calistir()
    o = sonuc.okuma
    denetim_yaz(g.oturum, current_user, "log_yukle", ad,
                f"{len(o.olaylar)} olay, {o.hatali} okunamayan satır, {yeni} yeni alarm",
                istemci_ip())
    g.oturum.commit()
    return jsonify({"dosya": ad, "tur": sonuc.kaynak.log_type, "olay": len(o.olaylar),
                    "ilgisiz": o.ilgisiz, "okunamayan": o.hatali,
                    "okunamayan_ornekler": [{"satir": n, "metin": m} for n, m in
                                            o.hatali_ornekler],
                    "yeni_alarm": yeni}), 201


@bp.get("/kaynaklar")
@rol_gerekli("izleyici")
def kaynaklar():
    return jsonify([{"id": k.id, "ad": k.name, "tur": k.log_type, "toplam": k.total_lines,
                     "olay": k.parsed_lines, "ilgisiz": k.ignored_lines, "okunamayan": k.bad_lines,
                     "zaman": zaman(k.loaded_at)}
                    for k in g.oturum.scalars(select(LogSource).order_by(LogSource.id.desc()))])


# ---------------------------------------------------------------- yönetim (admin)

@bp.get("/denetim")
@rol_gerekli("admin")
def denetim():
    s = select(AuditLog)
    if islem := request.args.get("islem"):
        s = s.where(AuditLog.action == islem)
    if kul := request.args.get("kullanici"):
        s = s.where(AuditLog.username == kul)
    return _sayfali(s.order_by(AuditLog.id.desc()), denetim_sozluk)


@bp.get("/kullanicilar")
@rol_gerekli("analist")
def kullanicilar():
    kayitlar = g.oturum.scalars(select(User).order_by(User.username))
    if current_user.role != "admin":  # analistler sadece atama listesi için ad ve rol görür
        return jsonify([{"kullanici": k.username, "rol": k.role} for k in kayitlar
                        if k.active and k.role != "izleyici"])
    return jsonify([kullanici_sozluk(k) for k in kayitlar])


@bp.post("/kullanicilar")
@rol_gerekli("admin")
def kullanici_ekle():
    veri = request.get_json(silent=True) or {}
    ad, sifre, rol = str(veri.get("kullanici", "")), str(veri.get("sifre", "")), veri.get("rol")
    if not KULLANICI_ADI.match(ad):
        return hata(400, "Kullanıcı adı 3-32 karakter; harf, rakam, _ . - olabilir")
    if rol not in ROLLER:
        return hata(400, f"Rol şunlardan biri olmalı: {', '.join(ROLLER)}")
    if sorun := sifre_kontrol(sifre):
        return hata(400, sorun.capitalize())
    if g.oturum.scalar(select(User).where(func.lower(User.username) == ad.lower())):
        return hata(409, "Bu kullanıcı adı zaten var")
    k = User(username=ad, password_hash=sifre_hashle(sifre), role=rol)
    g.oturum.add(k)
    denetim_yaz(g.oturum, current_user, "kullanici_ekle", ad, f"rol={rol}", istemci_ip())
    g.oturum.commit()
    return jsonify(kullanici_sozluk(k)), 201


@bp.patch("/kullanicilar/<int:kullanici_id>")
@rol_gerekli("admin")
def kullanici_guncelle(kullanici_id: int):
    k = g.oturum.get(User, kullanici_id)
    if k is None:
        return hata(404, "Kullanıcı bulunamadı")
    veri = request.get_json(silent=True) or {}
    degisiklikler = []
    if k.id == current_user.id and (veri.get("aktif") is False or
                                    ("rol" in veri and veri["rol"] != "admin")):
        return hata(400, "Kendi hesabınızı kapatamaz veya yetkinizi düşüremezsiniz")
    if "rol" in veri:
        if veri["rol"] not in ROLLER:
            return hata(400, f"Rol şunlardan biri olmalı: {', '.join(ROLLER)}")
        degisiklikler.append(f"rol: {k.role} -> {veri['rol']}")
        k.role = veri["rol"]
    if "aktif" in veri:
        if not isinstance(veri["aktif"], bool):
            return hata(400, "'aktif' true/false olmalı")
        degisiklikler.append(f"aktif: {k.active} -> {veri['aktif']}")
        k.active = veri["aktif"]
    if "sifre" in veri:
        if sorun := sifre_kontrol(str(veri["sifre"])):
            return hata(400, sorun.capitalize())
        k.password_hash = sifre_hashle(str(veri["sifre"]))
        degisiklikler.append("şifre değiştirildi")
    if not degisiklikler:
        return hata(400, "Değiştirilecek alan yok (rol, aktif, sifre)")
    denetim_yaz(g.oturum, current_user, "kullanici_guncelle", k.username,
                "; ".join(degisiklikler), istemci_ip())
    g.oturum.commit()
    return jsonify(kullanici_sozluk(k))


# ---------------------------------------------------------------- canlı mod

@bp.get("/canli")
@rol_gerekli("izleyici")
def canli_durum():
    return jsonify(current_app.extensions["nobetci_canli"].durum())


@bp.post("/canli")
@rol_gerekli("admin")
def canli_kontrol():
    islem = (request.get_json(silent=True) or {}).get("islem")
    akis = current_app.extensions["nobetci_canli"]
    if islem == "baslat":
        if not akis.baslat():
            return hata(409, "Canlı akış zaten çalışıyor")
    elif islem == "durdur":
        akis.durdur()
    else:
        return hata(400, "islem 'baslat' veya 'durdur' olmalı")
    denetim_yaz(g.oturum, current_user, f"canli_{islem}", None, None, istemci_ip())
    g.oturum.commit()
    return jsonify(akis.durum())


# ---------------------------------------------------------------- yapay zekâ (Paket 3)

GEMINI_UYARI = ("Ücretsiz Gemini katmanında Google gönderilen içeriği ürün geliştirmede "
                "kullanabilir. Bu yüzden IP, kullanıcı ve sunucu adları maskelenerek gönderilir.")


@bp.get("/ai/durum")
@rol_gerekli("izleyici")
def ai_durum():
    try:
        s = saglayici_sec()
    except SaglayiciHatasi as e:
        return jsonify({"hazir": False, "hata": str(e)})
    return jsonify({"hazir": True, "saglayici": s.ad, "model": s.model, "harici": s.harici,
                    "gunluk_kullanim": gunluk_kullanim(g.oturum) if s.harici else None,
                    "gunluk_limit": gunluk_limit() if s.harici else None,
                    "uyari": GEMINI_UYARI if s.ad == "gemini" else None})


@bp.get("/alarmlar/<int:alarm_id>/aciklama")
@rol_gerekli("izleyici")
def aciklama_getir(alarm_id: int):
    a = g.oturum.get(Alert, alarm_id)
    if a is None:
        return hata(404, "Alarm bulunamadı")
    sonuc = son_aciklama(g.oturum, a)
    return jsonify({"var": False} if sonuc is None else {"var": True, **sonuc.sozluk()})


@bp.post("/alarmlar/<int:alarm_id>/aciklama")
@rol_gerekli("analist")
def aciklama_uret(alarm_id: int):
    a = g.oturum.get(Alert, alarm_id)
    if a is None:
        return hata(404, "Alarm bulunamadı")
    yenile = bool((request.get_json(silent=True) or {}).get("yenile"))
    try:
        saglayici = saglayici_sec()
        sonuc = alarm_acikla(g.oturum, a, saglayici, _tz(), _kural_aciklama(a.rule_id),
                             current_user.username, yenile=yenile)
    except LimitAsildi as e:
        return hata(429, str(e))
    except SaglayiciHatasi as e:
        g.oturum.rollback()
        return hata(502, f"Yapay zekâ servisi kullanılamadı: {e}")
    if not sonuc.onbellekten:
        denetim_yaz(g.oturum, current_user, "ai_aciklama", f"alarm #{a.id}",
                    f"sağlayıcı={sonuc.saglayici}, model={sonuc.model}", istemci_ip())
    g.oturum.commit()
    return jsonify({"var": True, **sonuc.sozluk()})
