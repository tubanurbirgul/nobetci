"""Kimlik doğrulama: JWT (access + refresh), roller, giriş hız sınırı.

Tasarım kararları:
  * Access token kısa ömürlüdür (15 dk) ve sadece Authorization başlığıyla gönderilir.
    Arayüz onu localStorage'a değil, bellekte (JS değişkeni) tutar.
  * Refresh token httpOnly + SameSite=Strict çerezdedir; JavaScript okuyamaz.
    Çerez CSRF koruması (double submit) açıktır.
  * Rol bilgisi token'a gömülmez; her istekte veritabanından okunur. Böylece bir kullanıcının
    rolü düşürülür veya hesabı kapatılırsa etkisi hemen görülür.
"""

from __future__ import annotations

import threading
from datetime import timedelta
from functools import wraps

from flask import Blueprint, current_app, g, jsonify, request
from flask_jwt_extended import (
    JWTManager,
    create_access_token,
    create_refresh_token,
    current_user,
    get_jwt,
    jwt_required,
    set_refresh_cookies,
    unset_refresh_cookies,
)
from sqlalchemy import func, select

from .. import config
from ..models import ROLLER, User, simdi
from ..services import denetim_yaz
from .guvenlik import SAHTE_HASH, HizSiniri, sifre_dogrula

bp = Blueprint("auth", __name__, url_prefix="/api/auth")
jwt = JWTManager()

ENGELLI_JTI: set[str] = set()  # çıkış yapılmış refresh token'lar (bellek içi)
_jti_kilit = threading.Lock()


def hata(kod: int, mesaj: str):
    return jsonify({"hata": mesaj}), kod


def istemci_ip() -> str:
    return request.remote_addr or "-"


def jwt_ayarla(app, gizli_anahtar: str, cerez_guvenli: bool) -> None:
    app.config.update(
        JWT_SECRET_KEY=gizli_anahtar,
        JWT_TOKEN_LOCATION=["headers", "cookies"],
        JWT_ACCESS_TOKEN_EXPIRES=timedelta(minutes=15),
        JWT_REFRESH_TOKEN_EXPIRES=timedelta(hours=8),
        JWT_COOKIE_SECURE=cerez_guvenli,
        JWT_COOKIE_SAMESITE="Strict",
        JWT_COOKIE_CSRF_PROTECT=True,
        JWT_REFRESH_COOKIE_PATH="/api/auth/",
        JWT_REFRESH_CSRF_COOKIE_PATH="/",
    )
    app.extensions["nobetci_giris_siniri"] = HizSiniri(limit=5, pencere_sn=300)
    app.extensions["nobetci_ip_siniri"] = HizSiniri(limit=20, pencere_sn=300)
    jwt.init_app(app)


@jwt.user_lookup_loader
def _kullanici_bul(_baslik, veri):
    kullanici = g.oturum.get(User, int(veri["sub"]))
    if kullanici is None or not kullanici.active:
        return None
    return kullanici


@jwt.token_in_blocklist_loader
def _engelli_mi(_baslik, veri) -> bool:
    return veri["jti"] in ENGELLI_JTI


@jwt.user_lookup_error_loader
def _kullanici_yok(_baslik, _veri):
    return hata(401, "Oturum geçersiz")


@jwt.unauthorized_loader
def _token_yok(_sebep):
    return hata(401, "Giriş yapmanız gerekiyor")


@jwt.invalid_token_loader
def _token_bozuk(_sebep):
    return hata(401, "Oturum geçersiz")


@jwt.expired_token_loader
def _token_suresi_doldu(_baslik, _veri):
    return hata(401, "Oturum süresi doldu")


@jwt.revoked_token_loader
def _token_iptal(_baslik, _veri):
    return hata(401, "Oturum kapatılmış")


def rol_gerekli(en_az: str):
    """Bu uç noktayı en az `en_az` rolündeki kullanıcılar çağırabilir (izleyici < analist < admin).

    Kontrol her zaman sunucuda yapılır; arayüzde butonun gizlenmesi güvenlik önlemi değildir.
    """
    sira = ROLLER.index(en_az)

    def dekorator(f):
        @wraps(f)
        @jwt_required(locations=["headers"])
        def sarici(*args, **kwargs):
            if ROLLER.index(current_user.role) < sira:
                return hata(403, "Bu işlem için yetkiniz yok")
            return f(*args, **kwargs)
        return sarici
    return dekorator


def kullanici_sozluk(k: User) -> dict:
    return {"id": k.id, "kullanici": k.username, "rol": k.role, "aktif": k.active,
            "olusturma": k.created_at.isoformat() + "Z",
            "son_giris": k.last_login.isoformat() + "Z" if k.last_login else None,
            "saat_dilimi": config.saat_dilimi().key}


@bp.post("/giris")
def giris():
    veri = request.get_json(silent=True) or {}
    ad = str(veri.get("kullanici", "")).strip()
    sifre = str(veri.get("sifre", ""))
    if not ad or not sifre:
        return hata(400, "Kullanıcı adı ve şifre gerekli")

    ip = istemci_ip()
    anahtar = f"{ip}|{ad.lower()}"
    siniri = current_app.extensions["nobetci_giris_siniri"]
    ip_siniri = current_app.extensions["nobetci_ip_siniri"]
    bekle = max(siniri.engelli_mi(anahtar), ip_siniri.engelli_mi(ip))
    if bekle:
        denetim_yaz(g.oturum, None, "giris_engellendi", ad, "hız sınırı aşıldı", ip)
        g.oturum.commit()
        yanit, kod = hata(429, f"Çok fazla başarısız deneme. {bekle} saniye sonra tekrar deneyin.")
        yanit.headers["Retry-After"] = str(bekle)
        return yanit, kod

    kullanici = g.oturum.scalar(select(User).where(func.lower(User.username) == ad.lower()))
    gecerli = sifre_dogrula(sifre, kullanici.password_hash if kullanici else SAHTE_HASH)
    if not kullanici or not gecerli or not kullanici.active:
        siniri.basarisiz(anahtar)
        ip_siniri.basarisiz(ip)
        denetim_yaz(g.oturum, None, "giris_basarisiz", ad, None, ip)
        g.oturum.commit()
        return hata(401, "Kullanıcı adı veya şifre hatalı")

    siniri.sifirla(anahtar)
    kullanici.last_login = simdi()
    denetim_yaz(g.oturum, kullanici, "giris", None, None, ip)
    g.oturum.commit()
    yanit = jsonify({
        "access_token": create_access_token(identity=str(kullanici.id)),
        "kullanici": kullanici_sozluk(kullanici),
    })
    set_refresh_cookies(yanit, create_refresh_token(identity=str(kullanici.id)))
    return yanit


@bp.post("/yenile")
@jwt_required(refresh=True, locations=["cookies"])
def yenile():
    return jsonify({
        "access_token": create_access_token(identity=str(current_user.id)),
        "kullanici": kullanici_sozluk(current_user),
    })


@bp.post("/cikis")
@jwt_required(refresh=True, locations=["cookies"])
def cikis():
    with _jti_kilit:
        ENGELLI_JTI.add(get_jwt()["jti"])
    denetim_yaz(g.oturum, current_user, "cikis", None, None, istemci_ip())
    g.oturum.commit()
    yanit = jsonify({"tamam": True})
    unset_refresh_cookies(yanit)
    return yanit


@bp.get("/ben")
@jwt_required(locations=["headers"])
def ben():
    return jsonify(kullanici_sozluk(current_user))
